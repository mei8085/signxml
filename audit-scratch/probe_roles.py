"""
Audit-boundary probe for ClaimedRole handling in signxml (task 847).

This script is a read-only/experiment harness: it generates its own key/cert,
signs an in-memory document with multiple ClaimedRole values, and exercises the
receiver path plus tamper scenarios. It does not modify the repository.

Run with the project venv:
    PYTHONPATH=<repo> .audit-venv/bin/python audit-scratch/probe_roles.py
"""

from __future__ import annotations

import copy
import datetime
import traceback

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree

from signxml.exceptions import InvalidDigest, InvalidSignature, SignXMLException
from signxml.util import namespaces
from signxml.xades import (
    XAdESSignatureConfiguration,
    XAdESSigner,
    XAdESVerifyResult,
    XAdESVerifier,
)

REPO = "/srv/fb2/mei8085/0847-signxml-2-36bc240c"
XADES_NS = namespaces.xades
DS_NS = namespaces.ds
NS = {"xades": XADES_NS, "ds": DS_NS}

DOC_XML = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<audit:report xmlns:audit="urn:example:audit" id="report-1">'
    b"<audit:title>Quarterly access review</audit:title>"
    b"<audit:amount currency=\"EUR\">1234</audit:amount>"
    b"</audit:report>"
)

ROLES = ["Chief Audit Officer", "财务负责人", "auditor@example.org", "Chief Audit Officer", ""]


def banner(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def make_self_signed_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "audit-signer.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert, key


def role_nodes(root):
    return root.findall(".//xades:SignerRole/xades:ClaimedRoles/xades:ClaimedRole", namespaces=NS)


def extract_roles_from_result(vr: XAdESVerifyResult):
    return [node.text for node in vr.signed_properties.findall(
        ".//xades:SignerRole/xades:ClaimedRoles/xades:ClaimedRole", namespaces=NS
    )]


def verify_doc(doc, cert, expect_references=3):
    verifier = XAdESVerifier()
    config = XAdESSignatureConfiguration(expect_references=expect_references)
    results = verifier.verify(doc, x509_cert=cert, expect_config=config)
    xades_results = [r for r in results if isinstance(r, XAdESVerifyResult)]
    assert len(xades_results) == 1, f"expected exactly one XAdESVerifyResult, got {len(xades_results)}"
    return results, xades_results[0]


def show_exception(label, fn):
    try:
        fn()
    except SignXMLException as exc:
        print(f"[{label}] {type(exc).__name__}: {exc}")
        return exc
    except Exception as exc:  # noqa: BLE001 - probe wants to see everything
        print(f"[{label}] UNEXPECTED {type(exc).__name__}: {exc}")
        traceback.print_exc(limit=2)
        return exc
    print(f"[{label}] NO EXCEPTION (verification accepted)")
    return None


def main() -> None:
    cert, key = make_self_signed_cert()

    # ---------------------------------------------------------------- A
    banner("A. Sign with FIVE ClaimedRole strings (duplicate + unicode + empty)")
    doc = etree.fromstring(DOC_XML)
    signer = XAdESSigner(claimed_roles=ROLES)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    signed = signer.sign(doc, key=key, cert=cert_pem)
    signed_bytes = etree.tostring(signed, xml_declaration=True, encoding="UTF-8")

    sr = signed.find(".//xades:SignerRole", namespaces=NS)
    print("Emitted SignerRole XML:")
    print(etree.tostring(sr, pretty_print=True, encoding="unicode"))
    nodes = role_nodes(signed)
    print(f"Node count in serialized signature: {len(nodes)}")
    print("Node texts in document order:", [n.text for n in nodes])
    print("Each ClaimedRole tag namespace:", {n.tag for n in nodes})
    print("Claim text carries no type/attributes:", [(n.attrib, n.text) for n in nodes])

    # --------------------------------------------------------------- B
    banner("B. Receiver verification and extraction of multiple roles")
    results, xvr = verify_doc(signed, cert)
    print(f"verify() returned {len(results)} VerifyResult objects (one per Reference)")
    for i, r in enumerate(results):
        tag = etree.QName(r.signed_xml).localname if r.signed_xml is not None else None
        print(f"  result[{i}]: signed root local tag = {tag!r}")
    roles_seen_raw = extract_roles_from_result(xvr)
    roles_seen = ["" if r is None else r for r in roles_seen_raw]
    print("Roles extracted from XAdESVerifyResult.signed_properties:")
    for i, r in enumerate(roles_seen_raw):
        print(f"  [{i}] {r!r}")
    assert roles_seen == ROLES, (roles_seen, ROLES)
    print("ASSERTION PASS: receiver sees all five roles, in order, duplicates preserved;")
    print("               empty-string role reads back as .text=None (lxml empty-element semantics)")
    print("signed_properties element tag:", xvr.signed_properties.tag)

    # --------------------------------------------------------------- C
    banner("C. Tamper with one ClaimedRole text after signing")
    tampered = etree.fromstring(signed_bytes)
    cfo_nodes = [n for n in role_nodes(tampered) if n.text == "财务负责人"]
    assert len(cfo_nodes) == 1
    cfo_nodes[0].text = "伪造的岗位 / Forged Role"
    show_exception("C1 role-text-tamper", lambda: verify_doc(tampered, cert))

    # --------------------------------------------------------------- D
    banner("D. Add an extra ClaimedRole node after signing")
    added = etree.fromstring(signed_bytes)
    claimed_roles_el = added.find(".//xades:SignerRole/xades:ClaimedRoles", namespaces=NS)
    extra = etree.SubElement(claimed_roles_el, f"{{{XADES_NS}}}ClaimedRole")
    extra.text = "INSERTED-ROLE"
    show_exception("D add-role-node", lambda: verify_doc(added, cert))

    # --------------------------------------------------------------- E
    banner("E. Delete a ClaimedRole node after signing")
    deleted = etree.fromstring(signed_bytes)
    victim = [n for n in role_nodes(deleted) if n.text == "Chief Audit Officer"][0]
    victim.getparent().remove(victim)
    show_exception("E delete-role-node", lambda: verify_doc(deleted, cert))

    # --------------------------------------------------------------- F
    banner("F. Tamper with the signed payload (outside SignerRole)")
    payload_tampered = etree.fromstring(signed_bytes)
    amount = payload_tampered.find(".//audit:amount", namespaces={"audit": "urn:example:audit"})
    amount.text = "9999"
    show_exception("F payload-tamper", lambda: verify_doc(payload_tampered, cert))

    # --------------------------------------------------------------- G
    banner("G. Valid signature over claims that are plainly arbitrary")
    # The library cannot distinguish a real job title from a fabricated one:
    # any strings the signer supplies are signed and verify successfully.
    liar = XAdESSigner(claimed_roles=["Chief Executive Officer", "Security Director"])
    liar_doc = liar.sign(etree.fromstring(DOC_XML), key=key, cert=cert_pem)
    _, liar_xvr = verify_doc(liar_doc, cert)
    print("verify() accepted claims:", extract_roles_from_result(liar_xvr))
    print("=> Verification success says nothing about whether these roles were granted.")

    # --------------------------------------------------------------- H
    banner("H. No claimed_roles argument / empty list -> no SignerRole element")
    for label, value in (("default None", None), ("empty list", [])):
        s = XAdESSigner(claimed_roles=value).sign(etree.fromstring(DOC_XML), key=key, cert=cert_pem)
        has_sr = s.find(".//xades:SignerRole", namespaces=NS) is not None
        _, xvr = verify_doc(s, cert)
        print(f"{label:12s}: SignerRole present={has_sr}; extracted roles={extract_roles_from_result(xvr)}")

    # --------------------------------------------------------------- I
    banner("I. Input type behavior (no runtime validation of claimed_roles)")
    for label, value in (("integer item", [12345]), ("None item", [None]), ("bare string", "ROLE-A,ROLE-B")):
        try:
            s = XAdESSigner(claimed_roles=value).sign(etree.fromstring(DOC_XML), key=key, cert=cert_pem)
            nodes = role_nodes(s)
            print(f"{label:12s}: sign OK; ClaimedRole texts = {[n.text for n in nodes]}")
        except Exception as exc:  # noqa: BLE001
            print(f"{label:12s}: sign raised {type(exc).__name__}: {exc}")

    # --------------------------------------------------------------- J
    banner("J. Same signer instance reused for two documents -> same roles each time")
    reusable = XAdESSigner(claimed_roles=["Fixed-Role"])
    s1 = reusable.sign(etree.fromstring(DOC_XML), key=key, cert=cert_pem)
    doc2 = etree.fromstring(b'<other xmlns="urn:example:other"><x/></other>')
    s2 = reusable.sign(doc2, key=key, cert=cert_pem)
    print("doc1 roles:", [n.text for n in role_nodes(s1)])
    print("doc2 roles:", [n.text for n in role_nodes(s2)])

    # --------------------------------------------------------------- K
    banner("K. Real interop fixtures carrying ClaimedRole (receiver path)")
    import base64
    from dataclasses import replace
    from signxml.algorithms import DigestAlgorithm, SignatureMethod

    def cert_midpoint(cert_b64: str):
        try:
            c = x509.load_der_x509_certificate(base64.b64decode("".join(cert_b64.split())))
        except ValueError:
            return None
        return c.not_valid_before_utc + (c.not_valid_after_utc - c.not_valid_before_utc) / 2

    for fixture in [
        f"{REPO}/test/xades/Signature-X-UK_ASC-2.xml",
        f"{REPO}/test/xades/factura_ejemplo2_32v1.xml",
    ]:
        tree = etree.parse(fixture)
        root = tree.getroot()
        cert_b64 = root.find(".//ds:X509Certificate", namespaces=NS).text
        cfg = XAdESSignatureConfiguration(
            signature_methods=list(SignatureMethod),
            digest_algorithms=list(DigestAlgorithm),
            expect_references=False,
        )
        vt = cert_midpoint(cert_b64)
        if vt is not None:
            cfg = replace(cfg, verification_time=vt)
        try:
            res = XAdESVerifier().verify(root, x509_cert=cert_b64, expect_config=cfg)
            xres = [r for r in res if isinstance(r, XAdESVerifyResult)]
            if xres:
                print(f"{fixture.split('/')[-1]}: VERIFY OK")
                print("  ClaimedRole texts:", extract_roles_from_result(xres[0]))
                certs_in_sig = root.findall(".//ds:X509Certificate", namespaces=NS)
                print("  embedded X509 cert count:", len(certs_in_sig))
            else:
                print(f"{fixture.split('/')[-1]}: verify returned no XAdESVerifyResult")
        except Exception as exc:  # noqa: BLE001
            print(f"{fixture.split('/')[-1]}: {type(exc).__name__}: {exc}")

    print("\nDone.")


if __name__ == "__main__":
    main()
