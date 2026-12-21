# Fixed certificates and revocation lists

The certificates and revocation lists here are fixed test vectors of the
development platform: a Root, the platform intermediate, the authorities
of a fixed set of organizations, their lists, passports, participant and
field signer certificates, and certificates each wrong in one stated way.
They are valid from 2026-01-01 to 2126-01-01 unless a test states a
shorter window.

They are written, together with `index.rs`, by the platform's own
fixture generator, which keeps the keys that sign as test authorities.
Nothing in this crate issues or signs a certificate or a list: the tests
read these files by name through `test_support::fixture`, and only the
end entity keys a test signs with live (a holder, a field signer, a
site) are derived here.

Do not edit these files or `index.rs` by hand; a needed certificate is
added to the generator and the set is written again whole.
