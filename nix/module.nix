self:
{
  lib,
  pkgs,
  config,
  ...
}:

let
  inherit (lib) types;

  cfg = config.services.bank;

  format = pkgs.formats.toml { };

  storageSecretFiles =
    let
      storageCfg = cfg.settings.storage or { };
    in
    lib.filter (p: p != null) [
      (storageCfg.access_key_file or null)
      (storageCfg.access-key-file or null)
      (storageCfg.secret_key_file or null)
      (storageCfg.secret-key-file or null)
      (storageCfg.token_file or null)
      (storageCfg.token-file or null)
    ];

  usesRuntimeAuthFiles =
    cfg.credentials != { }
    || (cfg.settings.auth or null) != null
    || storageSecretFiles != [ ];

  checkedConfigFile =
    if usesRuntimeAuthFiles then
      cfg.configFile
    else
      pkgs.runCommand "checked-bank-server.toml"
        {
          configFile = cfg.configFile;
        }
        ''
          cat $configFile

          export BANK_SERVER_TOKEN_HS256_SECRET_BASE64="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
          export BANK_SERVER_DATABASE_URL="sqlite://:memory:"
          ${cfg.package}/bin/bank serve --mode check-config -f $configFile
          cat <$configFile >$out
        '';

  bankAdminShim = pkgs.writeShellScript "bank-admin-shim" ''
    if [ -n "$BANK_ADMIN_PWD" ]; then
      cd "$BANK_ADMIN_PWD"
      if [ "$?" != "0" ]; then
        >&2 echo "Warning: Failed to change directory to $BANK_ADMIN_PWD"
      fi
    fi

    exec ${cfg.package}/bin/bank admin -f ${checkedConfigFile} "$@"
  '';

  bankAdminWrapper =
    let
      systemdRunArgs = lib.filter (s: s != "") (
        [
          "--quiet"
          "--pipe"
          "--pty"
          "--wait"
          "--collect"
          "--service-type=exec"
        ]
        ++ lib.optional (cfg.environmentFile != null) "--property=EnvironmentFile=${cfg.environmentFile}"
        ++ map (c: "--property=LoadCredential=${c}") (
          lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials
        )
        ++ [
          "--property=DynamicUser=yes"
          "--property=User=${cfg.user}"
          "--property=Group=${cfg.group}"
          "--property=StateDirectory=bank"
          ''"--property=Environment=BANK_ADMIN_PWD=$(pwd)"''
          "--working-directory /"
          "--"
        ]
      );
    in
    pkgs.writeShellScriptBin "bank-admin" ''
      exec systemd-run \
        ${lib.concatStringsSep " \\\n        " systemdRunArgs} \
        ${bankAdminShim} "$@"
    '';

  hasLocalPostgresDB =
    let
      url = cfg.settings.database.url or "";
      localStrings = [
        "localhost"
        "127.0.0.1"
        "/run/postgresql"
      ];
      hasLocalStrings = lib.any (lib.flip lib.hasInfix url) localStrings;
    in
    config.services.postgresql.enable && lib.hasPrefix "postgresql://" url && hasLocalStrings;
in
{
  imports = [
    (lib.mkRenamedOptionModule [ "services" "bank" "credentialsFile" ] [ "services" "bank" "environmentFile" ])
  ];

  options = {
    services.bank = {
      enable = lib.mkEnableOption "bank, the Nix Binary Cache server";

      package = lib.mkOption {
        type = types.package;
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.bank;
        description = "Package containing the unified bank binary.";
      };

      environmentFile = lib.mkOption {
        description = ''
          Path to an EnvironmentFile containing required environment
          variables:

          - BANK_SERVER_TOKEN_RS256_SECRET_BASE64: The base64-encoded RSA PEM PKCS1 of the
            RS256 JWT secret. Generate it with `openssl genrsa -traditional 4096 | base64 -w0`.
        '';
        type = types.nullOr types.path;
        default = null;
      };

      credentials = lib.mkOption {
        type = types.attrsOf types.str;
        default = { };
        description = "systemd LoadCredential entries (name -> host path) exposed under /run/credentials/bank.service/<name>.";
      };

      user = lib.mkOption {
        description = ''
          The user under which bank runs.
        '';
        type = types.str;
        default = "bank";
      };

      group = lib.mkOption {
        description = ''
          The group under which bank runs.
        '';
        type = types.str;
        default = "bank";
      };

      settings = lib.mkOption {
        description = ''
          Structured configurations of bank.
        '';
        type = format.type;
        default = { }; # setting defaults here does not compose well
      };

      configFile = lib.mkOption {
        description = ''
          Path to an existing bank configuration file.

          By default, it's generated from `services.bank.settings`.
        '';
        type = types.path;
        default = format.generate "server.toml" cfg.settings;
        defaultText = "generated from `services.bank.settings`";
      };

      mode = lib.mkOption {
        description = ''
          Mode in which to run the server.

          'monolithic' runs all components, and is suitable for single-node deployments.

          'api-server' runs only the API server, and is suitable for clustering.

          'garbage-collector' only runs the garbage collector periodically.

          A simple NixOS-based Bank deployment will typically have one 'monolithic' and any number of 'api-server' nodes.

          There are several other supported modes that perform one-off operations, but these are the only ones that make sense to run via the NixOS module.
        '';
        type = lib.types.enum [
          "monolithic"
          "api-server"
          "garbage-collector"
        ];
        default = "monolithic";
      };

      logFormat = lib.mkOption {
        description = ''
          Log output format for the bank server (sets `BANK_LOG_FORMAT`).
        '';
        type = types.enum [
          "pretty"
          "json"
        ];
        default = "pretty";
      };

      # Internal flags
      useFlakeCompatOverlay = lib.mkOption {
        description = ''
          Whether to insert the overlay with flake-compat.
        '';
        type = types.bool;
        internal = true;
        default = true;
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.environmentFile != null || (cfg.settings.auth or null) != null;
        message = ''
          Either <option>services.bank.environmentFile</option> or <option>services.bank.settings.auth</option> must be configured.
        '';
      }
      {
        assertion = cfg.environmentFile == null || !lib.isStorePath cfg.environmentFile;
        message = ''
          <option>services.bank.environmentFile</option> points to a path in the Nix store. The Nix store is globally readable.

          You should use a quoted absolute path to prevent leaking secrets in the Nix store.
        '';
      }
      {
        assertion = lib.all (path: lib.hasPrefix "/" path && !lib.hasPrefix "/nix/store/" path) (builtins.attrValues cfg.credentials);
        message = "services.bank.credentials source files must be absolute runtime paths outside the Nix store.";
      }
      {
        assertion =
          let
            tokenCfg = cfg.settings.auth.token or { };
            proxyCfg = cfg.settings.auth.proxy or { };
            secretFiles =
              lib.filter (p: p != null) [
                (tokenCfg.hs512-secret-file or null)
                (tokenCfg.hs512_secret_file or null)
                (tokenCfg.mldsa65-secret-file or null)
                (tokenCfg.mldsa65_secret_file or null)
                (tokenCfg.mldsa65-pubkey-file or null)
                (tokenCfg.mldsa65_pubkey_file or null)
                (tokenCfg.hs256-secret-file or null)
                (tokenCfg.hs256_secret_file or null)
                (tokenCfg.revocation-webhook-secret-file or null)
                (tokenCfg.revocation_webhook_secret_file or null)
                (proxyCfg.proxy-secret-file or null)
                (proxyCfg.proxy_secret_file or null)
              ]
              ++ storageSecretFiles;
          in
          lib.all (p: !lib.hasPrefix "/nix/store/" (toString p)) secretFiles;
        message = "services.bank.settings.auth.token.*-file, auth.proxy.proxy-secret-file, and storage.*-file must not point into /nix/store/.";
      }
    ];

    services.bank.settings = {
      database.url = lib.mkDefault "sqlite:///var/lib/bank/server.db?mode=rwc";

      # "storage" is internally tagged
      # if the user sets something the whole thing must be replaced
      storage = lib.mkDefault {
        type = "local";
        path = "/var/lib/bank/storage";
      };
    };

    systemd.services.bank = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ] ++ lib.optionals hasLocalPostgresDB [ "postgresql.service" ];
      requires = lib.optionals hasLocalPostgresDB [ "postgresql.service" ];
      wants = [ "network-online.target" ];

      environment = {
        BANK_LOG_FORMAT = cfg.logFormat;
      };

      serviceConfig = {
        ExecStart = "${cfg.package}/bin/bank serve -f ${checkedConfigFile} --mode ${cfg.mode}";
        EnvironmentFile = lib.mkIf (cfg.environmentFile != null) cfg.environmentFile;
        LoadCredential = lib.mkIf (cfg.credentials != { }) (
          lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials
        );
        StateDirectory = "bank"; # for usage with local storage and sqlite
        DynamicUser = true;
        User = cfg.user;
        Group = cfg.group;
        Restart = "on-failure";
        RestartSec = 10;

        CapabilityBoundingSet = [ "" ];
        DeviceAllow = "";
        DevicePolicy = "closed";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        PrivateUsers = true;
        ProcSubset = "pid";
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        ReadWritePaths =
          let
            path = cfg.settings.storage.path;
            isDefaultStateDirectory = path == "/var/lib/bank" || lib.hasPrefix "/var/lib/bank/" path;
          in
          lib.optionals (cfg.settings.storage.type or "" == "local" && !isDefaultStateDirectory) [ path ];
        RemoveIPC = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@resources"
          "~@privileged"
        ];
        UMask = "0077";
      };
    };

    environment.systemPackages = [
      bankAdminWrapper
    ];
  };
}
