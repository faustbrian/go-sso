# Selected active SAML metadata refresh

Select `WithSAMLMetadataRefresh` on the existing organization-bound
`ProviderCredentialsService`. Its `SAMLMetadataRefreshApproval` must come from
independent deployment approval: exact provider ID, current provider version
and raw-document SHA-256. Never copy approval from the incoming request or
hash a newly downloaded document to approve itself. The original service and
ordinary disabled-only no-overlap rotations remain unchanged.

Pass the original `ProviderSAMLMetadataRefreshRequest` with its distinct public
`sso.SAMLIDPMetadataReference` to `ProviderSAMLMetadataRefresh`. The native owner
checks the configured ingress key, tenant, organization, provider, current
version and original lifetime again. It decrypts locally and uses the existing
`saml.ImportIDPMetadata` parser, without fetching or following URLs. The document
must be approved, remain valid through the ingress deadline, preserve the exact
installed IdP entity and Redirect endpoint, and contain a certificate set with
at least one byte-identical certificate from the installed set. Existing XML,
algorithm and certificate bounds remain enforced; the entire approved new set
is installed, not an automatically accumulated trust history.

The provider must already be enabled. The existing native credential owner
first reads existing mappings through `ReadPreparedRequestKey`. Existing input
always reaches its native recovery owner, never a new busy decision. For an
unmapped request, read-only preflight returns `SAMLMetadataRefreshBusyError`
before this invocation admits any key while an unexpired, uncompleted predecessor
SP transaction exists. If optional IdP
confirmation storage is installed, any live confirmation for that exact
provider also blocks refresh. Admission takes the same provider's shared lock,
so the final same-Work check excludes new custody between the authoritative
check and commit. Retry a known pre-admission busy request through the existing
owner after the original flow finishes; no new
request key, disablement or callback-successor policy is introduced.

The same transaction advances the provider metadata version, replaces only the
approved IdP pins and re-seals the identical existing enablement-proof bytes
under the successor metadata version. It retains enabled state, SP signer
generation/ciphertext, mapping, domains and all original proof timestamps,
expiry and scope. Audit, outbox, command preparation, rollback and unknown-result
reconciliation remain owned by the existing contributor. No new table or
migration is added. A race after durable mapping is not a known busy refusal:
the existing outcome owner retains Unknown/reconciliation rather than permission
to execute again. An expired proof is never renewed by this operation.

`ProviderCredentialsRotateResult.Active` denotes committed installation, not
new sign-in or domain authority. A consumer with static profile versions must
select the returned successor only after a committed original/recovered result.
Unknown or in-progress results require original-request reconciliation, not
blind profile advancement. Old-version new commands fail; original retries
recover historical results without reinstalling pins or renewing proof.

`TestNativeSAMLMetadataRefreshPreservesActiveProviderAndProof` uses the existing
disposable native SAML start/callback fixture. It covers live-flow refusal,
unchanged original callback completion, identical-request retry, active rollover,
unchanged proof freshness and SP custody, current routing, old-version refusal
and exactly-once recovery. Running it requires explicit fixture ownership.
