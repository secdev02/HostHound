# Collector modules

Each `.ps1` file in this directory is loaded by `Invoke-HostHoundCollector.ps1` if it defines `Invoke-HostHoundModule`.

Community modules can be placed here or passed with `-ModulePath`.

See `docs/MODULE_DEVELOPMENT.md` for the contract and safe contribution rules.
