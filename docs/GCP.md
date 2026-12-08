# Google Cloud

pq-inventory reads Google Cloud as one dedicated read-only service account, `pq-inventory-reader`, through Cloud Asset Inventory. A single grant at a project, folder or organization covers every project under it.

Last checked against Google's documentation: 2026-12-03.

## How access works

| Where pq-inventory runs | What it uses |
|---|---|
| Compute Engine VM or Cloud Run service with the reader attached | The attached account, as it is. Nothing else to set up. |
| Your laptop or any other machine | Your Application Default Credentials (`gcloud auth application-default login`), or your gcloud login, only to mint a one-hour token for the reader (IAM Credentials `generateAccessToken`). The token is cached in memory until it expires. |

No service account key is created or needed. If `GOOGLE_APPLICATION_CREDENTIALS` points at a key file the scan still works, and adds a note: the file is itself an RSA-2048 private key, and the tool recommends removing it.

The reader token is requested with the `cloud-platform.read-only` OAuth scope. Cloud Asset Inventory documents only `cloud-platform`; if it rejects the read-only scope, pq-inventory asks once for `cloud-platform` and says so in a note. The reader's IAM roles are read-only either way.

## Set up

```sh
gcloud auth application-default login
bash scripts/gcp-setup.sh projects/example-project
# or one grant for everything:
bash scripts/gcp-setup.sh organizations/123456789012 example-project
```

The script (about 150 lines, read it first) first checks that your gcloud account holds every permission it needs, through `testIamPermissions`, and stops with the list of missing ones before changing anything (`SKIP_CHECK=1` skips the check). Then it enables two APIs in the reader's project, creates the reader, grants the roles below, lets you mint tokens for the reader, and prints the commands that undo all of it.

| Role | Where | Why |
|---|---|---|
| `roles/cloudasset.viewer` | the scope | `cloudasset.assets.listResource`: resource metadata for every asset type. This is all the inventory needs. |
| `roles/serviceusage.serviceUsageConsumer` | the reader's project | Every Cloud Asset Inventory call needs `serviceusage.services.use` on the project whose quota it uses. |
| `roles/compute.viewer`, `roles/certificatemanager.viewer` | the scope, optional | Used only when Cloud Asset Inventory leaves out a certificate's public PEM, to read that one certificate. Skip with `DETAIL_ROLES=`. Without them such a certificate is reported with algorithm unknown. |
| `roles/iam.serviceAccountTokenCreator` | the reader service account only | Lets you (not everyone in the project) mint tokens for the reader. Skip with `MEMBER=none` when the reader is attached to the machine. |

Not needed, because Cloud Asset Inventory carries the fields: `roles/cloudkms.viewer`, `roles/iam.securityReviewer`, `roles/privateca.auditor`, `roles/browser`.

Then connect in the dashboard (kind `gcp`) with:

- **scope**: `projects/ID`, `folders/NUMBER`, `organizations/NUMBER`, or a bare project ID
- **reader** (optional for a project): defaults to `pq-inventory-reader@PROJECT.iam.gserviceaccount.com`
- **quota project** (optional): sent as `x-goog-user-project`. Leave empty to use the reader's own project.

Check connection reports which identity is used, mints a token, lists one asset, and names anything missing with the command that fixes it. Items marked "Optional" do not stop a scan.

The v0.1 command line path (`pq-inventory scan --gcp PROJECT`) is unchanged: it reads one project with your own credentials through each product's API.

### Without a reader

If you cannot create the reader (creating a service account needs `iam.serviceAccounts.create`), tick **Read with my own credentials** and give a project scope, with reader and quota project empty. The connection then makes the same reads as `pq-inventory scan --gcp PROJECT`: your Application Default Credentials, each product's list API, every request a GET (plus `testIamPermissions` in Check connection). The Viewer role is enough. The difference from a reader is the token: it carries all of your own permissions, not only read-only roles. Folders and organizations need the reader.

## What is read

All through `assets.list` with `contentType=RESOURCE`. Every request is a GET; the only POSTs are minting the reader's token and `testIamPermissions`, which reads the caller's own permissions.

| Asset type | What is recorded | Exposure comes from |
|---|---|---|
| Cloud KMS CryptoKey, CryptoKeyVersion | algorithm of enabled versions, purpose, protection level | internal: used only through the KMS API |
| IAM ServiceAccountKey | key algorithm, type, origin, validity. Google-managed keys are counted in a note | unknown: a downloaded key works anywhere |
| Compute TargetHttpsProxy, TargetSslProxy, SslPolicy | one summary per load balancer front end: minimum TLS version, profile, TLS 1.2 cipher suites, CNSA 1.0 check, post-quantum key exchange setting | forwarding rule `loadBalancingScheme` (EXTERNAL vs INTERNAL) |
| Compute SslCertificate, Certificate Manager Certificate | key algorithm of the leaf certificate | the load balancers that use it |
| Compute ForwardingRule, GlobalForwardingRule | probe targets: address, port, server names from attached certificates | scheme |
| Compute VpnTunnel, VpnGateway, ExternalVpnGateway | IKE version, peers, Diffie-Hellman groups offered; `ike` probe targets | gateway address |
| CA Service CertificateAuthority | key algorithm from `keySpec` (or the KMS key version); tagged widely depended on (inferred) | internal |
| Binary Authorization Attestor | signature algorithm of each PKIX key | internal |
| IAM WorkloadIdentityPoolProvider | provider type and issuer; algorithm when a JWKS is uploaded, otherwise unknown with a note | internet: accepts outside tokens |
| Cloud SQL Instance | server CA key algorithm, database version, SSL mode | public IP and authorized networks |
| GKE Cluster | cluster CA key algorithm, control plane version | public or private control plane endpoint |
| Cloud Run Service, DomainMapping | probe targets (service URL, custom domains) | ingress setting |
| Cloud DNS ManagedZone, ResourceRecordSet | DNSSEC key algorithms; A, AAAA and CNAME names as probe targets | zone visibility |
| Resource Manager Project | labels, which give owner and tags | |

Each asset has an `exposure_source` attribute saying why it is internet-facing or not. Labels `owner`/`team`/`contact`, `criticality`/`tier`, `data-retention` and `long-lived-data` on the resource or its project become the owner and tags, each with its source.

### What configuration cannot show

- **Load balancer TLS**: the summary comes from the SSL policy and Google's documented profile tables, not a handshake. A CUSTOM policy does not change TLS 1.3 cipher suites, and Google chooses the ECDHE curve. The probe targets let the domains connector confirm what is negotiated.
- **Cloud VPN**: tunnels do not list ciphers unless they are pinned. The Diffie-Hellman groups recorded are Google's documented defaults (https://cloud.google.com/network-connectivity/docs/vpn/concepts/supported-ike-ciphers). For IKEv2 the peer chooses, so the algorithm is "unknown" until the `ike` probe answers; IKEv1 offers only group 2 (1024-bit).
- **Workload identity federation**: the issuer's signing keys live at the issuer.

## Never read

Private keys, passwords and shared secrets are not requested, and the code has no field to hold them: service account `privateKeyData`, certificate `privateKey`, VPN `sharedSecret`, Cloud SQL `rootPassword`, GKE `masterAuth.clientKey`. Tests feed these fields to the collector and check that none reaches the output.

## Not confirmed

- Whether Cloud Asset Inventory accepts the `cloud-platform.read-only` scope. Its reference lists only `cloud-platform`; the fallback above handles a rejection.
- Which fields Cloud Asset Inventory removes from each resource. Its documentation says "some sensitive fields are removed". Where a certificate PEM is absent the detail read is used.
- Whether the Cloud Run Service asset has the v1 or v2 shape. Both are parsed.
- That `testIamPermissions` accepts the detail permissions at folder and organization level. If the call fails, the check skips it.
