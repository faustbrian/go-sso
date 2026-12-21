# Explicit SAML metadata ingress

`SAMLIDPMetadataReference` is the bounded document-custody prerequisite for a
native metadata refresh. It does not install a provider or implement refresh.
Existing generic credential rotation cannot accept this distinct type, and
both `NewEncryptedCredentialReference` and `EncryptionContext` reject its
`SAMLIDPMetadataPurpose`. Ordinary credential JSON and AAD remain unchanged.

Trusted composition selects the existing `CredentialReferenceContext` with
`Protocol: "saml"`, `Purpose: SAMLIDPMetadataPurpose`, the exact tenant,
organization, provider, current provider version, configured ingress key and
original exclusive lifetime. `Generation` is the successor provider version.
Set `MetadataSHA256` from independent configuration approval. Computing a digest
from an untrusted download and passing it here does not authenticate metadata.

Use `MetadataEncryptionContext()` to create the envelope with the configured
envelope service. Encrypt the exact document bytes, not a certificate bundle.
Construct `NewSAMLIDPMetadataReference` with those encrypted bytes and the same
context. Documents contain 1..24576 bytes; envelopes remain at most 32768 bytes.
The constructor authenticates custody and plaintext/digest consistency only.
It neither parses XML nor grants current key or provider authority.

The distinct type is intentional: reusing the generic credential reference
would let an older native consumer misclassify the new purpose as an SP key
when module-version selection upgrades only the public root. There is no
conversion to that generic reference. `EncryptedEnvelope()` is an explicit
ciphertext projection for a separately selected native owner to reauthenticate;
implicit diagnostic output is redacted and JSON/text encoding is rejected.

The downstream native owner must authenticate the configured ingress key,
tenant, organization, provider, version and lifetime again, import the pinned
metadata with its existing parser, preserve the installed exact entity and
selected endpoints, validate old/new certificate overlap, and atomically change
the selected metadata version and trust set through the existing provider
transition. None of those operations is enabled by this prerequisite. Static
metadata import and explicit no-overlap certificate rotation are unchanged.
