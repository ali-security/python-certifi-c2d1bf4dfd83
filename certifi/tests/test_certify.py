import hashlib
import os
import re
import ssl
import unittest

import certifi


# SHA-256 fingerprints of the e-Tugra root certificates that must no longer be
# trusted (CVE-2023-37920, GHSA-xqr8-7jwr-rhp7).
ETUGRA_ROOT_SHA256 = {
    # E-Tugra Certification Authority
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c",
    # E-Tugra Global Root CA RSA v3
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2",
    # E-Tugra Global Root CA ECC v3
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13",
}

# SHA-256 fingerprints of the GLOBALTRUST root certificates that must no longer
# be trusted (CVE-2024-39689, GHSA-248v-346w-9cwc).
GLOBALTRUST_ROOT_SHA256 = {
    # GLOBALTRUST 2020
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
}

# SHA-256 fingerprints of the emSign root certificates that must no longer be
# trusted (CVE-2026-144304).
EMSIGN_ROOT_SHA256 = {
    # emSign ECC Root CA - G3
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
}

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL
)


def _sha256(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_etugra_roots_not_in_bundle(self) -> None:
        pems = PEM_CERT_RE.findall(certifi.contents())
        assert pems
        fingerprints = {_sha256(ssl.PEM_cert_to_DER_cert(pem)) for pem in pems}
        assert not fingerprints & ETUGRA_ROOT_SHA256

    def test_etugra_roots_not_trusted(self) -> None:
        # Load the bundle exactly as a TLS client would and make sure none of
        # the e-Tugra roots ends up as a trust anchor.
        context = ssl.create_default_context(cafile=certifi.where())
        anchors = context.get_ca_certs(binary_form=True)
        assert anchors
        fingerprints = {_sha256(der) for der in anchors}
        assert not fingerprints & ETUGRA_ROOT_SHA256

        for cert in context.get_ca_certs():
            for rdn in cert["subject"]:
                for _, value in rdn:
                    assert "e-tugra" not in value.lower()
                    assert "e-tuğra" not in value.lower()

    def test_globaltrust_roots_not_in_bundle(self) -> None:
        pems = PEM_CERT_RE.findall(certifi.contents())
        assert pems
        fingerprints = {_sha256(ssl.PEM_cert_to_DER_cert(pem)) for pem in pems}
        assert not fingerprints & GLOBALTRUST_ROOT_SHA256
        assert "GLOBALTRUST" not in certifi.contents()

    def test_globaltrust_roots_not_trusted(self) -> None:
        # Load the bundle exactly as a TLS client would and make sure none of
        # the GLOBALTRUST roots ends up as a trust anchor.
        context = ssl.create_default_context(cafile=certifi.where())
        anchors = context.get_ca_certs(binary_form=True)
        assert anchors
        fingerprints = {_sha256(der) for der in anchors}
        assert not fingerprints & GLOBALTRUST_ROOT_SHA256

        for cert in context.get_ca_certs():
            for rdn in cert["subject"]:
                for _, value in rdn:
                    assert "globaltrust" not in value.lower()
                    assert "e-commerce monitoring" not in value.lower()

    def test_emsign_ecc_g3_root_not_in_bundle(self) -> None:
        pems = PEM_CERT_RE.findall(certifi.contents())
        assert pems
        fingerprints = {_sha256(ssl.PEM_cert_to_DER_cert(pem)) for pem in pems}
        assert not fingerprints & EMSIGN_ROOT_SHA256
        assert "emSign ECC Root CA - G3" not in certifi.contents()

    def test_emsign_ecc_g3_root_not_trusted(self) -> None:
        # Load the bundle exactly as a TLS client would and make sure the
        # emSign ECC Root CA - G3 root does not end up as a trust anchor.
        context = ssl.create_default_context(cafile=certifi.where())
        anchors = context.get_ca_certs(binary_form=True)
        assert anchors
        fingerprints = {_sha256(der) for der in anchors}
        assert not fingerprints & EMSIGN_ROOT_SHA256

        for cert in context.get_ca_certs():
            for rdn in cert["subject"]:
                for _, value in rdn:
                    assert "emsign ecc root ca - g3" not in value.lower()
