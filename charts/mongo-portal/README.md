# Mongo Portal

## Values validation

Chart 0.0.16 expands `values.schema.json` and keeps application 0.0.15. Substitute the documented environment variables in example profiles before validation. Helm checks their structure. Run `helm test` after installation to check the actual MongoDB connection, TLS and session configuration.

Mongo Portal lets people browse, query and monitor MongoDB using their own
database accounts. It supports SCRAM and MONGODB-OIDC, optional OpenShift or
OIDC sign-in, role-based access and auditing. The chart installs the portal
against an existing MongoDB deployment. It creates no MongoDB workloads,
persistent volumes or Secrets.

| Release | Value |
| --- | --- |
| Helm chart | `oci://registry-1.docker.io/mohankrishna999/mongo-portal-helm` |
| Chart version | `0.0.16` |
| Application version | `0.0.15` |
| Default image | `docker.io/mohankrishna999/mongo-portal:0.0.15` |
| Diagnostic image | `docker.io/mohankrishna999/mongo-portal:0.0.15-debug` |
| Image platform | `linux/amd64` |

## Before installation

Use Helm 3.8 or newer for OCI support. The default profile is **OpenShift**.
It creates a re-encrypt Route and requests a serving certificate from the
service CA. For standard Kubernetes, follow the Kubernetes section below.
The default deployment has two replicas. Prepare these resources in the
release namespace before installing.

| Resource | What to supply |
| --- | --- |
| Secret `mongo-portal-session` | A `session-key` containing at least 32 random bytes, shared by every replica. Keep this stable across upgrades. |
| ConfigMap `mongo-portal-mongodb-ca` | The MongoDB server CA bundle in `ca.crt` for the default TLS profile. |
| Secret `mongo-portal-tls` | The portal's serving certificate (`tls.crt`) and private key (`tls.key`). The OpenShift service CA supplies this by default. On Kubernetes, provide it yourself. |

The default profile needs a **credential-free MongoDB URI** and a public
HTTPS origin. Users sign in with their own identities. Supply credentials
through mounted Secrets and keep them out of Helm values, command arguments
and ConfigMaps. The default NetworkPolicy needs an explicit MongoDB egress
rule. Allow every replica-set member the driver can discover.

## OpenShift example

Save this as `portal-values.yaml`. Replace the example hostnames and pod
labels with your own. The MongoDB certificate must cover the database
hostname. Set the origin to the exact browser URL.

```yaml
platform: openshift
route:
  enabled: true
  host: portal.apps.example.org
env:
  PORTAL_PUBLIC_URL: https://portal.apps.example.org
  MONGODB_URI: mongodb://db.example.org:27017/
networkPolicy:
  egress:
    mongodb:
      - to:
          - namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: mongodb
            podSelector:
              matchLabels:
                app: mongodb
        ports: [27017]
```

The example permits the selected database pods in the `mongodb` namespace.
For external database servers, replace the two selectors with an `ipBlock`
for each permitted address range. Review the DNS and HTTPS egress rules
for your API server, MongoDB and identity providers.

## Kubernetes

Keep the `env` and MongoDB egress settings above. Merge these changes into
the same file. Use the actual DNS namespace and the selector for your
ingress controller. The Service remains private until you configure an
Ingress or a gateway. If using a gateway, route to the HTTPS service port,
enable session affinity and set `PORTAL_PUBLIC_URL` to its HTTPS origin.

```yaml
platform: kubernetes
route:
  enabled: false
tls:
  serviceCA: false
networkPolicy:
  ingress:
    from:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: ingress-nginx
    metricsFrom: []
  egress:
    dns:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: kube-system
```

For a chart-managed Ingress, set `ingress.enabled`, `ingress.className`,
`ingress.host` and `ingress.tlsSecretName`. Configure the controller's HTTPS
backend and cookie affinity annotations. Browser sessions are local to the
replica that opened them.

## Install and verify

Use a namespace where the prerequisites already exist. Keep the original
release name and namespace when upgrading from the local `mongo-portal` chart.
The OCI package name includes `-helm`. Workload names and selectors retain
the original `mongo-portal` application name.

```sh
CHART=oci://registry-1.docker.io/mohankrishna999/mongo-portal-helm
VERSION=0.0.16
RELEASE=mongo-portal
NAMESPACE=mongo-portal

helm template "$RELEASE" "$CHART" --version "$VERSION" \
  -n "$NAMESPACE" -f portal-values.yaml
helm upgrade --install "$RELEASE" "$CHART" --version "$VERSION" \
  -n "$NAMESPACE" -f portal-values.yaml --wait --timeout 5m
helm test "$RELEASE" -n "$NAMESPACE" --logs
```

The test runs a read-only preflight for the configured network, certificates,
database and identity providers. A ready pod alone does not verify those
connections. Review the [preflight guide](https://github.com/krishnamanaiducloud/mongo-portal/blob/main/docs/preflight.md)
and verify a sign-in with a least-privileged MongoDB user.

## Configuration

| Setting | Behavior |
| --- | --- |
| `image.repository`, `image.tag` | Defaults to the public repository and the chart's `appVersion`. Override for a mirror. |
| `image.variant` | `production` by default. `debug` selects the matching `-debug` tag with diagnostic tools. |
| `image.digest` | Overrides the tag and variant. Use the digest for the selected image. |
| `config.profiles` | Connection profiles and database authentication settings. Profile lists replace the default list. |
| `env`, `extraEnv`, `envFrom` | Supply placeholders for the configuration. Explicit `env` values override `envFrom`. |
| `config.identity.requireSSO` | Defaults to `false`. Configure and validate an identity provider before requiring SSO. |
| `rbacPolicy` | Set the default role and group mappings. MongoDB continues to enforce each user's database permissions. |
| `secrets.*`, `mongodbCA.configMap` | Names of pre-existing resources mounted by the portal and preflight pod. |
| `openshift.requiredSCC`, `openshift.sccRoleBinding.create` | Opt in to an existing custom SCC and role. A dedicated SCC is optional. |
| `autoscaling.enabled`, `serviceMonitor.enabled` | Optional. Require the autoscaling/v2 API and a ServiceMonitor CRD respectively. |

To pin the verified production image, add this override to your values.

```yaml
image:
  digest: sha256:7bbae7727afe92890181a4696184caa192c73689775719d6bf9eebeba72a2ade
```

For diagnostics, the matching debug image digest is
`sha256:fa986d324d56f6bd4c25a70fd7963621b3ad6b10f14c439f055afceeab338806`.

Pull the chart to inspect the complete defaults and advanced examples.

```sh
helm pull "$CHART" --version "$VERSION" --untar
helm show values ./mongo-portal-helm
```

The two files in `mongo-portal-helm/examples/` are templates. Replace each
`${NAME}` placeholder before using them. The advanced OpenShift example opts
into a pre-existing SCC, a shared store, persistent audit and a ServiceMonitor.
The Kubernetes example configures OIDC and an Ingress. Review the
[configuration reference](https://github.com/krishnamanaiducloud/mongo-portal/blob/main/docs/configuration.md),
[deployment prerequisites](https://github.com/krishnamanaiducloud/mongo-portal/blob/main/docs/ORGANIZATION_CONFIGURATION.md)
and [RBAC guide](https://github.com/krishnamanaiducloud/mongo-portal/blob/main/docs/rbac.md)
for those settings.

## Rollback and removal

Find the previous revision with `helm history "$RELEASE" -n "$NAMESPACE"`,
then run `helm rollback "$RELEASE" REVISION -n "$NAMESPACE" --wait` using its
revision number. A rollout can end active sessions. To remove the chart,
run `helm uninstall "$RELEASE" -n "$NAMESPACE"`. The external MongoDB
deployment and resources you created separately remain in place.

## Signature verification

For releases signed with the [Cosign release key](https://raw.githubusercontent.com/krishnamanaiducloud/mongo-portal/main/cosign.pub), check the SHA-256 fingerprint of the DER public key against `artifacthub.io/signKey` and a trusted copy. Verify the immutable chart manifest digest using `cosign verify --key cosign.pub --new-bundle-format=false registry-1.docker.io/mohankrishna999/mongo-portal-helm@sha256:<digest>`. The Signed badge depends on registry evidence for each version.
