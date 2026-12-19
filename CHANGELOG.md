# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.20261219.0] - 2026-12-19

### Changed
- Rebuild without changes since v0.20261218.0: the tag only exists so that the container image is rebuilt with the component versions currently pinned in osism/release (above all the osism package) and is released under the same version as the other OSISM container images

## [v0.20261218.0] - 2026-12-18

### Changed
- Rebuild without changes since v0.20261202.1: the tag only exists so that the container image is rebuilt with the component versions currently pinned in osism/release (above all the osism package) and is released under the same version as the other OSISM container images

## [v0.20261202.1] - 2026-12-02

### Changed
- Rebuild without changes since v0.20261202.0: the tag only exists so that the container image is rebuilt with the component versions currently pinned in osism/release (above all the osism package) and is released under the same version as the other OSISM container images

## [v0.20261202.0] - 2026-12-02

### Changed
- Drop first_boot from exported config context since it holds first-boot-only values, not host variables (osism/container-image-inventory-reconciler#592)

### Dependencies
- loguru 0.7.3 → 0.8.0 (osism/container-image-inventory-reconciler#591)

## [v0.20261111.0] - 2026-11-11

### Fixed
- Drop deleted host_vars/group_vars files from the fast inventory and stop hiding rsync errors there (osism/container-image-inventory-reconciler#587)
- Show the actual error output when the image push task fails instead of suppressing it (osism/container-image-inventory-reconciler#585)
- Skip NetBox keys already set in host_vars file so manual values are not overwritten (osism/container-image-inventory-reconciler#588)

### Dependencies
- pytest-mock 3.16.0 → 3.17.0 (osism/container-image-inventory-reconciler#583)
- pytest 9.1.1 → 9.2.0 (osism/container-image-inventory-reconciler#586)

## [v0.20261019.0] - 2026-10-19

### Changed
- Label the built image with the commits it contains from the osism/release, osism/defaults and osism/generics sources, pin the base image by digest, and record it via org.opencontainers.image.base.name, base.digest, documentation and url labels (osism/container-image-inventory-reconciler#581)

### Dependencies
- pynetbox 7.8.0 → 7.9.0 (osism/container-image-inventory-reconciler#580)

## [v0.20261011.0] - 2026-10-11

### Fixed
- Install python3-packaging so the pip module works on the debian-trixie nodeset (osism/container-image-inventory-reconciler#578)

## [v0.20261008.0] - 2026-10-08

### Changed
- Rebuild without changes since v0.20261001.0: the tag only exists so that the container image is rebuilt with the component versions currently pinned in osism/release (above all the osism package) and is released under the same version as the other OSISM container images

## [v0.20261001.0] - 2026-10-01

### Dependencies
- pytest-mock 3.15.1 → 3.16.0 (osism/container-image-inventory-reconciler#575)

## [v0.20260810.0] - 2026-08-10

### Added
- Add Ceph extractor that resolves ceph_parameters from a device's custom field or config context and writes them to 999-netbox-ceph.yml (osism/container-image-inventory-reconciler#566)

### Dependencies
- ansible-core 2.19.3 → 2.19.11 (osism/container-image-inventory-reconciler#568)
- dynaconf 3.3.2 → 3.3.5 (osism/container-image-inventory-reconciler#571, osism/container-image-inventory-reconciler#572, osism/container-image-inventory-reconciler#573)

## [v0.20260721.0] - 2026-07-21

### Added
- Add tier 4 unit tests for the bulk loader, interface handler, and connection manager, with supporting conftest factories (osism/container-image-inventory-reconciler#548)
- Add tier 5 unit tests for FRRExtractor and NetplanExtractor, covering interface-walking helpers, the full extract pipelines per interface kind, and config-context merging (osism/container-image-inventory-reconciler#554)
- Add tier 6 unit tests for the dnsmasq package covering test factories, dhcp_config, base, interface_handler, manager_mode, manager, metalbox_mode helpers, and metalbox_mode DHCP host/option collectors and device processing (osism/container-image-inventory-reconciler#555)

### Changed
- Set accept-ra to false for BGP unnumbered leaf connections (osism/container-image-inventory-reconciler#553)

### Fixed
- Fix project-board automation for fork pull requests by switching to pull_request_target and scoping the shared secret (osism/container-image-inventory-reconciler#561)
- Pin CycloneDX SBOM spec version to 1.6 to fix SBOM upload rejections by DependencyTrack (osism/container-image-inventory-reconciler#563)
- Emit config-context-only netplan/FRR defaults instead of silently dropping them when interface auto-generation produces no output before the config-context merge (osism/container-image-inventory-reconciler#554)
- Guard routed metalbox dnsmasq write against an unresolved OOB interface, preventing a broken "metalbox,None,None" dnsmasq config from being emitted (osism/container-image-inventory-reconciler#555)

### Dependencies
- pynetbox 7.7.0 → 7.8.0 (osism/container-image-inventory-reconciler#557)
- ghcr.io/astral-sh/uv 0.11.21 → 0.11.22 (osism/container-image-inventory-reconciler#558)
- pytest 9.1.0 → 9.1.1 (osism/container-image-inventory-reconciler#559)
- dynaconf 3.2.13 → 3.3.2 (osism/container-image-inventory-reconciler#564, osism/container-image-inventory-reconciler#565, osism/container-image-inventory-reconciler#567)

## [v0.20260615.0] - 2026-06-15

### Added
- Add Netbox connectivity pre-check that fails fast with a clear error message when Netbox is unreachable or the API token lacks permissions (osism/container-image-inventory-reconciler#464)
- Add pytest-based unit test harness for files/netbox/, wired into Zuul check, gate, and periodic-daily jobs (osism/container-image-inventory-reconciler#526)
- Add tier 2 unit tests for filters, device_mapping, and parallel_processor modules (osism/container-image-inventory-reconciler#539)
- Generate Netplan bond interfaces from NetBox LAG/port channel interfaces, defaulting to an LACP port channel with per-LAG overrides via netplan_parameters (osism/container-image-inventory-reconciler#542)
- Add make_ip/make_interface/make_fake_api test factories (osism/container-image-inventory-reconciler#545)

### Changed
- Update references from the renamed osism/cfg-generics repository to osism/generics (osism/container-image-inventory-reconciler#522)
- Automatically add newly opened issues and pull requests to the project board (osism/container-image-inventory-reconciler#532)
- Remove unused `netbox_client` parameter from `GnmicExtractor` (osism/container-image-inventory-reconciler#547)

### Fixed
- Fix ansible.cfg being briefly absent or falling back to the image-default config during startup and reconciliation cycles by staging and atomically publishing it via rsync (osism/container-image-inventory-reconciler#521, osism/container-image-inventory-reconciler#536)
- Fix eager NetBox token secret-file read and shared mutable default lists/dicts leaking between `Config` instances (osism/container-image-inventory-reconciler#537)
- Harden Netplan LAG/bond generation so ineligible LAGs and members can no longer produce inconsistent or invalid netplan: skip mgmt_only/disabled LAGs and drop disabled members instead of emitting them as orphaned or broken ethernet entries, skip a bond entirely when it has no eligible members, and reject LAG/member custom-field overrides that would reintroduce IP config or break MAC-based interface renaming (osism/container-image-inventory-reconciler#542)

### Dependencies
- dynaconf 3.2.12 → 3.2.13 (osism/container-image-inventory-reconciler#520)
- ghcr.io/astral-sh/uv 0.10.10 → 0.11.21 (osism/container-image-inventory-reconciler#518, osism/container-image-inventory-reconciler#523, osism/container-image-inventory-reconciler#533, osism/container-image-inventory-reconciler#540, osism/container-image-inventory-reconciler#541, osism/container-image-inventory-reconciler#544, osism/container-image-inventory-reconciler#549)
- pynetbox 7.6.1 → 7.7.0 (osism/container-image-inventory-reconciler#534)
- pytest 8.4.2 → 9.1.0 (osism/container-image-inventory-reconciler#529, osism/container-image-inventory-reconciler#556)
- pytest-cov 6.0.0 → 7.1.0 (osism/container-image-inventory-reconciler#527, osism/container-image-inventory-reconciler#530)
- pytest-mock 3.14.1 → 3.15.1 (osism/container-image-inventory-reconciler#528)

## [v0.20260322.0] - 2026-03-22

### Added
- Add secrets extraction and vault-aware YAML serialization, writing Ansible Vault encrypted values from the `secrets` custom field to `999-netbox-secrets.yml` (osism/container-image-inventory-reconciler#489)
- Add routed OOB dnsmasq support for metalbox mode, grouping DHCP hosts by per-prefix tags when the metalbox has no VLAN interfaces (osism/container-image-inventory-reconciler#492)
- VRF dummy interface support for netplan and FRR extractors, enabling per-VRF loopback devices for EVPN/VRF deployments (osism/container-image-inventory-reconciler#496)
- Make dnsmasq DHCP lease time configurable via `DNSMASQ_LEASE_TIME` (osism/container-image-inventory-reconciler#497)
- OOB-tagged virtual interface selection for dnsmasq when loopback0 is absent (osism/container-image-inventory-reconciler#500)
- Servicesleaf device role for FRR switch roles and FRR uplinks without remote AS for yrzn-type devices (osism/container-image-inventory-reconciler#505)
- Per-label-prefix FRR uplink lists (e.g. frr_uplinks_data, frr_uplinks_bmc) (osism/container-image-inventory-reconciler#507)
- Manager-readonly reconciler mode for read-only NetBox tokens (osism/container-image-inventory-reconciler#508)
- Minified hosts-minified.yml with only hosts and group memberships for faster ansible-inventory queries (osism/container-image-inventory-reconciler#512)
- Fast inventory directory with JSON index and lazy-loaded host_vars/group_vars for faster Ansible startup (osism/container-image-inventory-reconciler#516)
- Prepare v0.20260317.0 release notes (osism/container-image-inventory-reconciler#519)

### Changed
- Deep-merge `local_context_data` into auto-generated `frr_parameters` and `netplan_parameters`, with `local_context_data` taking precedence on conflicts (osism/container-image-inventory-reconciler#488)
- Decouple dnsmasq device selection from the inventory tag filter so entries are generated for all active devices with a qualifying OOB interface (osism/container-image-inventory-reconciler#491)
- Use config_context instead of local_context_data for netplan and FRR parameter merging, enabling segment-level Config Context defaults (osism/container-image-inventory-reconciler#503)
- Exclude ironic_osism_ prefixed secrets from inventory host vars (osism/container-image-inventory-reconciler#504)
- Suppress remote AS warning for yrzn-type remote devices (osism/container-image-inventory-reconciler#506)
- Disable Ansible deprecation warnings in inventory reconciler (osism/container-image-inventory-reconciler#509)
- Filter out empty string keys from config context to avoid Ansible deprecation warnings (osism/container-image-inventory-reconciler#511)

### Fixed
- Add secrets to the default data types so extracted vault values are actually written to the inventory (osism/container-image-inventory-reconciler#490)
- Fix prefix tag suffix overflow for routed OOB mode when more than 26 prefixes share the same VLAN ID (osism/container-image-inventory-reconciler#493)
- Only include used OOB prefixes in routed dnsmasq DHCP ranges and options to avoid generating empty entries for unused subnets (osism/container-image-inventory-reconciler#494)
- Assign routed OOB prefix tags only after filtering to used prefixes, ensuring sequential suffixes without gaps (osism/container-image-inventory-reconciler#495)
- Bind dnsmasq to OOB-facing physical interfaces in routed OOB mode so DHCP relay packets are received correctly (osism/container-image-inventory-reconciler#498)
- Dnsmasq loopback0 interface name now uses hardcoded "loopback0" to match netplan convention (osism/container-image-inventory-reconciler#501)
- Trailing '=' on hostnames with hyphens in merged inventory files (osism/container-image-inventory-reconciler#510)
- YAML parsing failure on !vault tags in hosts.yml (osism/container-image-inventory-reconciler#513)
- strip_hostvars not stripping group vars from minified hosts.yml, so hosts-minified.yml ended up the same size as hosts.yml (osism/container-image-inventory-reconciler#514)
- strip_hostvars not recursing into top-level group keys like "all" (osism/container-image-inventory-reconciler#515)
- group_vars precedence by adding 999- prefix when moving files into directories to ensure operator overrides take priority (osism/container-image-inventory-reconciler#517)

### Dependencies
- ghcr.io/astral-sh/uv 0.9.27 → 0.10.10 (osism/container-image-inventory-reconciler#485, osism/container-image-inventory-reconciler#486, osism/container-image-inventory-reconciler#487, osism/container-image-inventory-reconciler#499, osism/container-image-inventory-reconciler#502)

## [v0.20260129.0] - 2026-01-29

### Dependencies

- pynetbox 7.6.0 → 7.6.1 (osism/container-image-inventory-reconciler#484)

## [v0.20260128.0] - 2026-01-28

### Added
- Make `ceph_rgw_default_port` configurable in RGW hosts (osism/container-image-inventory-reconciler#470)
- Add MTU for loopback interface in netplan configuration
- Add VXLAN interface support for VRF assignments in netplan config (osism/container-image-inventory-reconciler#477)
- Add VXLAN tunnel support for netplan `network_tunnels` configuration (osism/container-image-inventory-reconciler#480)

### Changed
- Bump DHCP lease time from 12h to 28d (osism/container-image-inventory-reconciler#472)
- Support arbitrary VRF naming conventions (e.g., "VrfStorage") with table ID fallback to Route Distinguisher (osism/container-image-inventory-reconciler#481)

### Fixed
- Remove redundant `effective_default_mtu` assignment in netplan extractor
- Fix VXLAN interface detection to match by name pattern instead of type field (osism/container-image-inventory-reconciler#479)
- Fix VRF RD parsing to accept plain numeric values (osism/container-image-inventory-reconciler#482)
- Fix duplicate YAML keys when writing to single-file host_vars (osism/container-image-inventory-reconciler#483)

### Dependencies
- ghcr.io/astral-sh/uv 0.9.16 → 0.9.27 (osism/container-image-inventory-reconciler#471, osism/container-image-inventory-reconciler#473, osism/container-image-inventory-reconciler#475, osism/container-image-inventory-reconciler#478)
- pynetbox 7.5.0 → 7.6.0 (osism/container-image-inventory-reconciler#476)

## [v0.20251208.0] - 2025-12-08

### Added
- Initial CHANGELOG.md file with historical release notes (osism/container-image-inventory-reconciler#468)

### Dependencies
- ghcr.io/astral-sh/uv 0.9.13 → 0.9.16 (osism/container-image-inventory-reconciler#467)

## [v0.20251130.0] - 2025-11-30

### Dependencies
- ghcr.io/astral-sh/uv 0.9.11 → 0.9.13

## [v0.20251125.0] - 2025-11-25

### Added
- Site-based inventory grouping for devices by their NetBox site assignment (`site-{site_slug}` groups)
- `metalbox.osism.xyz` as additional dynamic host entry in Metalbox Mode
- `frr_local_pref` custom field support for FRR uplinks with conflict resolution (uses higher value when both local and remote interfaces have the field set)
- `netplan_parameters` custom field support for loopback0 interfaces
- Support for cached AS numbers from `frr_parameters` custom field to avoid recalculation
- Empty groups initialization from `NETBOX_ROLE_MAPPING` to allow referencing groups without errors

### Changed
- Filter out-of-band (mgmt_only) interfaces from netplan configuration for non-metalbox nodes
- Terminology change from "cache" to "write" for parameter storage operations

### Fixed
- VRF generation timing in netplan extractor to ensure VRFs only reference validated interfaces
- FRR remote AS lookup in manager mode by adding API fallback when bulk_loader has no cached data for remote devices

### Removed
- `FLUSH_CACHE` environment variable and persistent caching logic for custom field parameters
- OpenContainers Annotations of type URL (`org.opencontainers.image.documentation`, `org.opencontainers.image.url`) from container build labels

### Dependencies
- python 3.13-alpine → 3.14-alpine
- ghcr.io/astral-sh/uv 0.9.7 → 0.9.11

## [v0.20251101.0] - 2025-11-01

### Added
- Parallel device processing with configurable concurrency using ThreadPoolExecutor
- Automatic retry with exponential backoff for transient API failures
- New configuration options: PARALLEL_PROCESSING_ENABLED, MAX_WORKERS, MAX_RETRIES, RETRY_DELAY, RETRY_BACKOFF, API_TIMEOUT

### Changed
- Batched bulk loading for interfaces and IP addresses to minimize API calls (90-100x reduction)
- BulkDataLoader now required throughout the codebase for optimized API access

### Removed
- File-based cache system (WRITE_CACHE functionality and file_cache.py module)

### Dependencies
- ghcr.io/astral-sh/uv 0.9.5 → 0.9.7

## [v0.20251029.0] - 2025-10-29

### Added
- VRF support to netplan parameters - automatic VRF configuration generation when NetBox interfaces are assigned to VRFs, including table ID extraction from VRF name convention (vrfXX pattern) and proper netplan structure generation

## [v0.20251028.0] - 2025-10-28

### Added
- Metalbox mode now additionally fetches devices with role=metalbox regardless of normal filter criteria
- Switch dnsmasq parameter aggregation for metalbox mode - switches with managed-by-metalbox tag are included in dnsmasq configuration
- DNSMASQ_SWITCH_ROLES environment variable for configuring which device roles are considered switches for dnsmasq operations
- `netbox` target to change.sh script for updating netbox files from the repository
- Support for generating dnsmasq MAC entries for switches without IP addresses

### Changed
- Switches are now excluded from FRR/Netplan parameter generation - they only receive dnsmasq parameters
- Management-only interfaces (mgmt_only=True) are now excluded from FRR BGP uplink detection
- Metalbox dnsmasq_parameters custom field now stores only switch device parameters, excluding the metalbox's own parameters
- Dnsmasq entry collection now uses dictionary-based deduplication to prevent duplicate entries on repeated runs

### Fixed
- Fixed duplicate dnsmasq entries accumulating in metalbox mode on repeated runs
- Fixed dnsmasq_interfaces being reset to empty list in cache, causing VLAN interfaces to be lost on subsequent runs
- Fixed gnmic parameters not being generated for switch devices in metalbox mode

### Dependencies
- ghcr.io/astral-sh/uv 0.8.22 → 0.9.5
- ansible-core 2.19.2 → 2.19.3
- dynaconf 3.2.11 → 3.2.12

## [v0.20250927.0] - 2025-09-27

### Changed
- Rename 50-infrastruture → 50-infrastructure (fix typo in inventory filename)

### Dependencies
- ghcr.io/astral-sh/uv 0.8.19 → 0.8.22

## [v0.20250920.0] - 2025-09-20

### Dependencies
- ghcr.io/astral-sh/uv 0.8.17 → 0.8.19

## [v0.20250914.0] - 2025-09-14

### Added
- Container image signing with cosign in Zuul build pipeline
- Configurable IPv6 address (fd33:fd0e:2aee::42/128) for metalbox loopback0 interfaces via DEFAULT_METALBOX_IPV6 parameter
- INVENTORY_IGNORE_PROVISION_STATE configuration option to bypass provision state filter for Ironic devices
- INVENTORY_IGNORE_MAINTENANCE_STATE configuration option to bypass maintenance state filter for devices
- Support for _segment_default_mtu in device config context for per-device/per-segment MTU configuration

### Changed
- Disabled interfaces now handled differently: FRR excludes them completely, Netplan includes them with activation-mode "off"
- NETBOX_TOKEN, NETBOX_API, and INVENTORY_RECONCILER_MODE settings now explicitly converted to strings with whitespace stripping

### Fixed
- IPv6 networks now skipped in dnsmasq DHCP configuration generation

### Dependencies
- ansible-core 2.18.6 → 2.19.2
- ghcr.io/astral-sh/uv 0.7.20 → 0.8.17

## [v0.20250711.0] - 2025-07-11

### Added
- GNMI host vars support for metalbox-managed switches with `managed-by-metalbox` tag
- GNMI parameter collection and writing for metalbox mode with new GnmicManager component
- DHCP option 3 (Gateway) for VLANs in routed VLAN groups in metalbox mode
- DHCP option 42 (NTP) for VLANs in metalbox mode
- Default DHCP tag `ironic` for devices with `managed-by-ironic` tag
- `INVENTORY_FROM_NETBOX` environment variable to control inventory file writing
- Metalbox mode support for FRR and Netplan parameter caching in NetBox custom fields

### Changed
- FRR and Netplan parameters are now always generated for all managed nodes regardless of mode
- Use `set:` instead of `tag:` syntax for dnsmasq dhcp-mac directives (device type slugs and custom DHCP tags)
- Check for `routed` substring in VLAN group names instead of exact match
- Use tag slug instead of tag name for `managed-by-ironic` detection
- Dnsmasq variables in metalbox mode now use `__metalbox` postfix notation
- Metalbox devices always get config_context written to host_vars
- Renamed GNMI extractor to Gnmic for consistency
- Standardized GnmicExtractor initialization pattern to match other extractors by accepting api, netbox_client, and file_cache parameters in constructor

### Fixed
- Correct dnsmasq dhcp-mac syntax from `tag:` to `set:` for device type slugs
- Trailing colon removed from completion log message in prepare-vars.py
- OOB IP extraction in GNMI extractor now uses proper interface detection via mgmt_only flag and managed-by-osism tag instead of name-pattern matching

### Dependencies
- ghcr.io/astral-sh/uv 0.7.8 → 0.7.20

## [v0.20250530.0] - 2025-05-30

### Added
- Support for extracting specific NetBox custom fields (frr_parameters, netplan_parameters) into dedicated inventory files via `NETBOX_DATA_TYPES` environment variable
- Configurable device filtering via `NETBOX_FILTER_INVENTORY` environment variable for flexible device selection based on status, tags, device type, site, or other NetBox attributes
- Support for multiple device filters in `NETBOX_FILTER_INVENTORY` using a list of filter dictionaries with OR operation and automatic duplicate removal
- Device role-based group assignment with configurable role mappings via `NETBOX_ROLE_MAPPING` environment variable
- Generation of dnsmasq DHCP host configurations for devices with OOB management interfaces
- Generation of dnsmasq DHCP ranges for OOB networks with managed-by-osism tag
- Support for dnsmasq_dhcp_macs parameter based on device type slugs
- Support for dnsmasq_dhcp_tag custom field to override device type for DHCP MAC tagging
- Automatic netplan parameters generation from NetBox interface data with support for both regular and loopback interfaces
- Automatic FRR parameters generation with configurable switch roles and AS number calculation
- New environment variables: `DEFAULT_MTU` for interface MTU configuration, `DEFAULT_LOCAL_AS_PREFIX` for FRR AS prefix, `FRR_SWITCH_ROLES` for configurable switch device roles
- Modular extractor classes (`BaseExtractor`, `ConfigContextExtractor`, `CustomFieldExtractor`, `NetplanExtractor`, `PrimaryIPExtractor`, `FRRExtractor`) following single responsibility principle
- Caching of auto-generated dnsmasq parameters (dnsmasq_dhcp_hosts, dnsmasq_dhcp_macs) in the dnsmasq_parameters custom field
- Persistent file-based caching for custom field values with `WRITE_CACHE` configuration option
- `FLUSH_CACHE` environment variable to force regeneration of cached custom field values
- Link-local IPv6 and DHCP disable for interfaces connected to switches without IP addresses
- Metalbox dummy interface with IP address 192.168.42.10/24 for devices with metalbox role in metalbox mode
- dnsmasq_interfaces parameter for metalbox mode to collect virtual interfaces with untagged VLANs
- dnsmasq_dynamic_hosts parameter for metalbox mode with entries for OOB networks
- VLAN tags to DHCP host entries in metalbox mode (format: "mac,hostname,ip,set:vlanXXX")
- dnsmasq_dhcp_options parameter for VLAN-specific DNS servers in metalbox mode
- VLAN interfaces now inherit MTU from parent interface instead of always using the default
- IPv4 and IPv6 addresses now included for regular interfaces in netplan configuration
- Support for interface-specific netplan_parameters custom field that gets merged into interface configuration
- CLAUDE.md documentation file for Claude Code guidance when working with the NetBox module

### Changed
- Moved yq from runtime dependency to build-time dependency only
- Refactored render-python-requirements.py with improved error handling, type hints, and modular functions
- Refactored generate-clustershell-ansible-file.py with better code organization and security improvements
- Refactored handle-inventory-overwrite.py with improved logging and modular functions
- Refactored merge-ansible-cfg.py with comprehensive error handling and validation
- Refactored move-group-vars.py with type hints and better file handling
- Modernized generate-inventory-from-netbox.py with pathlib for improved cross-platform compatibility
- Modernized merge-ansible-cfg.py with pathlib
- Split monolithic NetBox inventory generation script into modular structure with separate modules: config.py, netbox_client.py, data_extractor.py, inventory_manager.py, device_mapping.py, dnsmasq_manager.py, and utils.py
- Split monolithic dnsmasq_manager.py into modular components (base, interface_handler, dhcp_config, manager_mode, metalbox_mode, manager)
- Refactored NetBox client into modular architecture with separate modules for base classes, caching, connection management, exceptions, device filtering, and interface handling
- Inventory manager refactored into modular components (base, data_cache, file_writer, host_group_writer, manager)
- Refactored `config.py` to extract default values to module-level constants and fix mutable default arguments using dataclass field factories
- Split monolithic `DeviceDataExtractor` with static methods into smaller, focused extractor classes
- Device group assignment now uses device roles instead of tags
- Default behavior adds devices only to the 'generic' group instead of role-specific groups
- Metalbox role devices are now always assigned to generic, manager, and control groups, ignoring NETBOX_ROLE_MAPPING
- Configuration management now uses dynaconf for environment variables
- Primary IP extraction now prioritizes IPv4 over IPv6 addresses
- Renamed ROLE_MAPPING environment variable to NETBOX_ROLE_MAPPING
- Rename loopback0 interface throughout the codebase (previously dummy0)
- Replace network_dummy_interfaces list with network_dummy_devices dictionary for more consistent netplan configuration structure
- Change default AS prefix from 42 to 4200 for FRR configuration
- Interface fetching in netplan extractor now uses proper API filtering by `device_id`
- IP address fetching for loopback0 interfaces now uses API filters
- Tag filtering now uses slugs instead of names for consistency
- Netplan parameters are now written directly without wrapper in YAML output
- Skip provision state check for ironic devices in metalbox mode
- Require Celery for operation (removed crontab/crond support)
- Dnsmasq configuration keys now use inventory hostname instead of device name
- DHCP range format changed from "start,end,mask,static" to "start,static,mask,12h" with network address and 12-hour lease time
- Dynamic host entry format in metalbox mode changed to "metalbox,ip,vlanVLAN_ID"
- DHCP options in metalbox mode now filtered to only include VLANs whose prefix has managed-by-osism tag
- Data extraction logging now uses device name instead of inventory hostname
- Improved file cache behavior to always read from existing cache file regardless of `WRITE_CACHE` setting
- Improved logging in handle-inventory-overwrite.py to track removed groups
- Removed file path from logging in generate-clustershell-ansible-file.py
- Cleaned up redundant "NetBox" prefix in logging messages
- Refreshed Zuul secrets

### Fixed
- Primary IP address extraction now correctly strips CIDR notation
- Dynaconf envvar_prefix configuration corrected to False
- Templates path configuration now correctly defaults to `/netbox/templates/`
- Inventory file merger regex handling for proper INI format output
- Respect inventory_hostname custom field in dnsmasq parameter file paths
- ModuleNotFoundError for ABC module (incorrect import statement)
- Dynamic host entry format in metalbox mode now correctly uses VLAN ID
- Duplicate "vlan" prefix in metalbox dynamic host entries that caused entries like "vlanvlan123"

### Removed
- NetBox synchronization functionality (import-netbox playbook, sync scripts, ansible collection requirements)
- yq Python package dependency
- Crontab and crond support (CELERY environment variable no longer used)

### Dependencies
- ghcr.io/astral-sh/uv 0.6.13 → 0.7.8
- ansible-core 2.18.4 → 2.18.6
- pynetbox 7.4.1 → 7.5.0
- dynaconf 3.2.11 (new)

## [v0.20250408.0] - 2025-04-08

### Changed
- Use dtrack.osism.tech instead of osism.dtrack.regio.digital for dependency tracking
- Only checkout specific tags when not building latest version
- Decouple the image build from the old OSISM X.Y.Z release scheme
- Use uv instead of pip for Python package management
- Remove v prefix from version tags

### Fixed
- Fix typo in git checkout command (`chechkout` → `checkout`)

### Dependencies
- ansible-core 2.18.1 → 2.18.4
- jinja2 3.1.5 → 3.1.6
- netbox.netbox 3.20.0 → 3.21.0
- ghcr.io/astral-sh/uv 0.6.12 → 0.6.13
