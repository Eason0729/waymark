# Docker discovery

`DockerSource::run` owns an `ApplicationSource` and supplies complete inventories followed by lifecycle changes. Lost observation ends the Interconnect session until a fresh inventory is available.

Services use `waymark.host`, `waymark.port`, `waymark.path` and `waymark.auth`. Paths and authorization stay separate; compatible replicas share traffic. Backend addresses and container identifiers stay local.

See [Services and Docker](https://hackmd.io/@bY7-jtvfTlqMODVrDR33bQ/rJZKVPs6zl).
