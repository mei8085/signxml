"""
Second probe (revised): trust modes with a proper CA/leaf chain, free-form
ClaimedRole content under schema AnyType, and the scope boundary between the
verified SignedProperties and unattested role nodes elsewhere in the document.
"""

from __future__ import annotations

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree

from signxml.util import namespaces
from signxml.xades import XAdESSignatureConfiguration, XAdESSigner, XAdESVerifyResult, XAdESVerifier

X = namespaces.xades
NS = {"xades": X, "ds": namespaces.ds, "role": "urn:example:role-vocab"}

DOC_XML = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<audit:report xmlns:audit="urn:example:audit" id="report-1">'
    b"<audit:title>Quarterly access review</audit:title></audit:report>"
)


def banner(t):
    print("\n" + "=" * 78)
    print(t)
    print("=" * 78)


def make_ca_and_leaf():
    now = datetime.datetime.now(datetime.timezone.utc)

    def dn(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    ca_key = rsa.generate_private_key(65537, 2048)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(dn("Audit Example Root CA"))
        .issuer_name(dn("Audit Example Root CA"))
        .public_key(ca_key.public_key())
        .serial_number(0xCAFE)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(65537, 2048)
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(dn("signer.audit.example"))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(0xBEEF)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return ca_cert, ca_key, leaf_cert, leaf_key


def roles_in_tree(root):
    return root.findall(".//xades:SignerRole/xades:ClaimedRoles/xades:ClaimedRole", namespaces=NS)


def verified_roles(xvr):
    return [n.text for n in xvr.signed_properties.findall(
        ".//xades:SignerRole/xades:ClaimedRoles/xades:ClaimedRole", namespaces=NS
    )]


def main():
    ca_cert, _ca_key, leaf_cert, leaf_key = make_ca_and_leaf()
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)

    signed = XAdESSigner(claimed_roles=["Auditor"]).sign(
        etree.fromstring(DOC_XML), key=leaf_key, cert=[leaf_pem.decode(), ca_pem.decode()]
    )

    # ------------------------------------------------------- L: trust modes
    banner("L. Trust modes for the SAME signature (leaf + CA embedded)")
    for label, kwargs in [
        ("default (certifi store)", {}),
        ("ca_pem_file=our CA", {"ca_pem_file": None}),  # replaced below with a temp file
        ("x509_cert=pinned leaf", {"x509_cert": leaf_cert}),
    ]:
        if label.startswith("ca_pem"):
            ca_path = "/srv/fb2/mei8085/0847-signxml-2-36bc240c/audit-scratch/audit-ca.pem"
            with open(ca_path, "wb") as fh:
                fh.write(ca_pem)
            kwargs = {"ca_pem_file": ca_path}
        try:
            res = XAdESVerifier().verify(
                signed, expect_config=XAdESSignatureConfiguration(expect_references=3), **kwargs
            )
            xvr = [r for r in res if isinstance(r, XAdESVerifyResult)][0]
            print(f"{label:28s}: ACCEPTED; roles={verified_roles(xvr)}")
        except Exception as exc:  # noqa: BLE001
            print(f"{label:28s}: {type(exc).__name__}: {str(exc)[:220]}")

    # ----------------------- M1: structured ClaimedRole, child elements only
    banner("M1. ClaimedRole containing arbitrary child elements (lax any) - signed & verified")

    def add_structured_role(signed_signature_properties, sig_root, signing_settings):
        sr = etree.SubElement(signed_signature_properties, f"{{{X}}}SignerRole", nsmap={"xades": X})
        crs = etree.SubElement(sr, f"{{{X}}}ClaimedRoles", nsmap={"xades": X})
        cr = etree.SubElement(crs, f"{{{X}}}ClaimedRole", nsmap={"xades": X})
        code = etree.SubElement(cr, "{urn:example:role-vocab}roleCode")
        code.text = "ROLE-AUTH-ADMIN"
        hint = etree.SubElement(cr, "{urn:example:role-vocab}issuerHint")
        hint.text = "self-declared vocabulary"

    signer = XAdESSigner(claimed_roles=None)
    signer.signed_signature_properties_annotators.append(add_structured_role)
    structured_signed = signer.sign(etree.fromstring(DOC_XML), key=leaf_key, cert=leaf_pem)
    print(etree.tostring(structured_signed.find(".//xades:SignerRole", namespaces=NS),
                        pretty_print=True, encoding="unicode"))
    try:
        res = XAdESVerifier().verify(
            structured_signed, x509_cert=leaf_cert,
            expect_config=XAdESSignatureConfiguration(expect_references=3),
        )
        xvr = [r for r in res if isinstance(r, XAdESVerifyResult)][0]
        cr = xvr.signed_properties.find(".//xades:ClaimedRole", namespaces=NS)
        print("verify (default schema validation): ACCEPTED; itertext =", list(cr.itertext()))
    except Exception as exc:  # noqa: BLE001
        print(f"verify raised {type(exc).__name__}: {str(exc)[:300]}")

    # ----------------------- M2: arbitrary attribute on ClaimedRole
    banner("M2. ClaimedRole with undeclared attribute - schema wildcard behavior")

    def add_attr_role(signed_signature_properties, sig_root, signing_settings):
        sr = etree.SubElement(signed_signature_properties, f"{{{X}}}SignerRole", nsmap={"xades": X})
        crs = etree.SubElement(sr, f"{{{X}}}ClaimedRoles", nsmap={"xades": X})
        cr = etree.SubElement(crs, f"{{{X}}}ClaimedRole", nsmap={"xades": X})
        cr.set("level", "3")
        cr.text = "Manager"

    signer2 = XAdESSigner(claimed_roles=None)
    signer2.signed_signature_properties_annotators.append(add_attr_role)
    attr_signed = signer2.sign(etree.fromstring(DOC_XML), key=leaf_key, cert=leaf_pem)
    try:
        XAdESVerifier().verify(
            attr_signed, x509_cert=leaf_cert,
            expect_config=XAdESSignatureConfiguration(expect_references=3),
        )
        print("verify with attribute: ACCEPTED")
    except Exception as exc:  # noqa: BLE001
        print(f"verify raised {type(exc).__name__}: {str(exc)[:260]}")

    # ----------------------------- N: unattested role node outside SignedProperties
    banner("N. Inject extra SignerRole into ds:Object but OUTSIDE SignedProperties")
    base = XAdESSigner(claimed_roles=["Attested-Role-1", "Attested-Role-2"]).sign(
        etree.fromstring(DOC_XML), key=leaf_key, cert=leaf_pem
    )
    injected = etree.fromstring(etree.tostring(base))
    obj = injected.find(".//ds:Signature/ds:Object", namespaces=NS)
    stray_sr = etree.SubElement(obj, f"{{{X}}}SignerRole", nsmap={"xades": X})
    stray_crs = etree.SubElement(stray_sr, f"{{{X}}}ClaimedRoles", nsmap={"xades": X})
    stray_cr = etree.SubElement(stray_crs, f"{{{X}}}ClaimedRole", nsmap={"xades": X})
    stray_cr.text = "UNATTESTED-ROLE"
    print("Document-wide ClaimedRole texts after injection:", [n.text for n in roles_in_tree(injected)])
    try:
        res = XAdESVerifier().verify(
            injected, x509_cert=leaf_cert,
            expect_config=XAdESSignatureConfiguration(expect_references=3),
        )
        xvr = [r for r in res if isinstance(r, XAdESVerifyResult)][0]
        print("verify() on injected document: ACCEPTED")
        print("Roles from VERIFIED SignedProperties result:", verified_roles(xvr))
        print(">>> document-wide XPath sees 3 roles; cryptographic evidence covers only the 2 inside SignedProperties")
    except Exception as exc:  # noqa: BLE001
        print(f"verify on injected document raised {type(exc).__name__}: {str(exc)[:300]}")

    # ----------------------------- O: result shape
    banner("O. XAdESVerifyResult surface")
    res = XAdESVerifier().verify(
        base, x509_cert=leaf_cert, expect_config=XAdESSignatureConfiguration(expect_references=3)
    )
    xvr = [r for r in res if isinstance(r, XAdESVerifyResult)][0]
    print("fields:", list(xvr.__dataclass_fields__))
    print("signature_key first line:", xvr.signature_key.decode().splitlines()[0])
    print("signed_properties tag:", xvr.signed_properties.tag)


if __name__ == "__main__":
    main()
