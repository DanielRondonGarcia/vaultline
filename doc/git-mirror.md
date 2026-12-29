# Git acquisition

The Control Plane image includes Git and Git LFS. Only HTTPS GitHub.com
(owner/repository) and Azure DevOps Services (organization/project/repository)
are accepted. Supply repository names, not URLs, and canonical names without
a transport suffix. Azure project names may include spaces. GitHub public
repositories need no token. Use read-only repository access for private sources.

Each URL has a separate bare cache. A first clone captures advertised refs;
later runs fetch and prune refs and download LFS objects for all refs. Submodule
repositories require separate entries. No checkout, platform metadata or
remote restore is performed. A failed acquisition discards the affected cache,
not previously stored snapshots. Use a private, dedicated, quota-limited volume:
periodic logical-size checks are not a filesystem hard limit.
