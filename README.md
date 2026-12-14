# ocs-tls-profiles

Provides the `TLSProfile` Kubernetes API for configuring TLS settings (protocol version, ciphers, key exchange groups) for components in a centralized, structured way.

The `api/` module is the primary artifact; see [api/README.md](api/README.md) for the API reference and usage. The rest of the repository is kubebuilder scaffolding for generating and distributing the CRD and no controllers are packaged.

## Install the CRD

```sh
make install
```

## OLM Bundle

Build and push an OLM bundle for distribution via OperatorHub or a custom catalog:

```sh
make -f Makefile.bundle.mk bundle-build bundle-push BUNDLE_IMG=<registry>/ocs-tls-profiles-bundle:tag
```

## License

Copyright 2026 Red Hat OpenShift Data Foundation.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
