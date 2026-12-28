"""Writes the test vectors next to this file with lxml (libxml2) and signxml.

These libraries share no code with ssotrail, so the vectors show that ssotrail agrees with others and
not only with itself. Run by hand: pip install lxml signxml, then python make.py
The keys exist only while the script runs. All names in the certificates say TEST ONLY.
"""

import base64
import datetime
import json
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from lxml import etree
from signxml import XMLSigner

HERE = pathlib.Path(__file__).parent
EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"

CANONICAL = [
    ("nothing to change", "<a/>", "a", [], False),
    ("quotes, spaces in tags and empty elements", "<r ><e  a='1'\n b = '&quot;' /></r >", "e", [], False),
    ("attribute order by namespace, then name",
     '<r xmlns:a="http://z" xmlns:b="http://a"><e b:y="1" a:x="2" z="3" b:B="4" b:a="5" A="6"/></r>', "e", [], False),
    ("declarations that are not used go away",
     '<r xmlns="urn:d" xmlns:a="urn:a" xmlns:b="urn:b"><a:e><a:f/></a:e></r>', "e", [], False),
    ("a prefix is declared where it is first used",
     '<r xmlns:a="urn:a" xmlns:b="urn:b"><a:e><b:f/><b:g><b:h/></b:g></a:e></r>', "e", [], False),
    ("a prefix used by an attribute only", '<r xmlns:a="urn:a"><e a:x="1"><f a:y="2"/></e></r>', "e", [], False),
    ("a prefix bound again", '<p:e xmlns:p="urn:1"><p:f xmlns:p="urn:2"><p:g xmlns:p="urn:1"/></p:f><p:h/></p:e>', "e", [], False),
    ("a prefix declared twice", '<p:e xmlns:p="urn:1"><p:f xmlns:p="urn:1"/></p:e>', "e", [], False),
    ("the default namespace switched off",
     '<e xmlns="urn:d"><f xmlns=""><g xmlns="urn:d"/><h/></f></e>', "e", [], False),
    ("no default namespace above an element without one", '<p:r xmlns:p="urn:p" xmlns="urn:d"><e xmlns=""/></p:r>', "e", [], False),
    ("inclusive prefixes", '<r xmlns:a="urn:a" xmlns:xs="urn:xs"><e t="xs:string"><a:f/></e></r>', "e", ["xs", "absent"], False),
    ("an inclusive prefix bound again below",
     '<r xmlns:x="urn:1"><e><f xmlns:x="urn:2"><g xmlns:x="urn:1"/></f></e></r>', "e", ["x"], False),
    ("xml attributes of ancestors are left behind", '<r xml:lang="en" xml:space="preserve"><e><f xml:lang="de"/></e></r>', "e", [], False),
    ("character references in text", "<e>&#13;&#9;&#10;&lt;&gt;&amp;&quot;&#39;&#xE9;&#x1F600;</e>", "e", [], False),
    ("character references in attributes", '<e a="&#13;&#9;&#10;&lt;>&amp;&quot;&apos;&#xE9;"/>', "e", [], False),
    ("white space in attributes", '<e a="1\t2\n3\r\n4 5"/>', "e", [], False),
    ("line ends", "<e>\r\n a\r b\n</e>", "e", [], False),
    ("CDATA", "<e>1<![CDATA[<b>&amp;]]>2</e>", "e", [], False),
    ("comments removed", "<e>1<!-- c -->2<f/><!--d--></e>", "e", [], False),
    ("comments kept", "<e>1<!-- c -->2<f/><!--d--></e>", "e", [], True),
    ("processing instructions", "<e>1<?go  there ?>2<?stop?></e>", "e", [], False),
    ("code points above U+FFFF sort last", '<e \U00010000="1" \uFDF0="2" a="3"/>', "e", [], False),
    ("mixed content", "<e> a <f> b </f> c <g/> d </e>", "e", [], False),
]


def local(root, name):
    return next(x for x in root.iter() if isinstance(x.tag, str) and etree.QName(x).localname == name)


def canonical():
    out = []
    for name, xml, element, prefixes, comments in CANONICAL:
        node = local(etree.fromstring(xml.encode()), element)
        # Text behind the element does not belong to it.
        node.tail = None
        data = etree.tostring(node, method="c14n", exclusive=True, with_comments=comments, inclusive_ns_prefixes=prefixes or None)
        out.append({"name": name, "xml": xml, "element": element, "inclusive": prefixes, "comments": comments, "canonical": data.decode()})
    return out


def certificate(key, name):
    subject = x509.Name([
        x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "ssotrail TEST ONLY"),
        x509.NameAttribute(x509.NameOID.COMMON_NAME, name),
    ])
    return (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(1).not_valid_before(datetime.datetime(2026, 1, 1)).not_valid_after(datetime.datetime(2036, 1, 1))
        .sign(key, hashes.SHA256())
    )


# Pretty-printed with CRLF, a comment, a type prefix that only a value uses, and text outside ASCII.
RESPONSE = """<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:unused="urn:unused" ID="_r" Version="2.0" IssueInstant="2026-12-27T10:00:01Z" Destination="https://app.sp.test/saml/acs">
  <saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://login.idp.test/metadata</saml:Issuer>RESPONSE_SIGNATURE
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" Version="2.0" ID="_a" IssueInstant="2026-12-27T10:00:01Z">
    <Issuer>https://login.idp.test/metadata</Issuer>ASSERTION_SIGNATURE
    <Subject><NameID>ada@corp.test</NameID></Subject>
    <!-- made for a test -->
    <AttributeStatement>
      <Attribute Name="name"><AttributeValue xsi:type="xs:string">Zo\u00eb &amp; \U0001F600</AttributeValue></Attribute>
    </AttributeStatement>
  </Assertion>
</samlp:Response>
""".replace("\n", "\r\n")
SPOT = '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"/>'


def sign(xml, reference, key, method, digest, prefixes):
    cert = certificate(key, "signing").public_bytes(serialization.Encoding.PEM).decode()
    signer = XMLSigner(signature_algorithm=method, digest_algorithm=digest, c14n_algorithm=EXC)
    root = signer.sign(etree.fromstring(xml), key=key, cert=cert, reference_uri=reference, id_attribute="ID",
                       inclusive_ns_prefixes=prefixes)
    return etree.tostring(root, encoding="UTF-8", xml_declaration=True)


def signed():
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    p256 = ec.generate_private_key(ec.SECP256R1())
    p384 = ec.generate_private_key(ec.SECP384R1())
    out = []

    def add(name, key, method, digest, *where, prefixes=None):
        xml = RESPONSE
        for spot in ("ASSERTION", "RESPONSE"):
            xml = xml.replace(f"{spot}_SIGNATURE", f"{spot}_SPOT" if spot in where else "")
        data = xml.encode()
        # The inner signature comes first, because the outer one covers it.
        for spot in where:
            data = data.replace(f"{spot}_SPOT".encode(), SPOT.encode())
            others = [s for s in where if f"{s}_SPOT".encode() in data]
            data = sign(data, {"ASSERTION": "_a", "RESPONSE": "_r"}[spot], key, method, digest, prefixes)
            assert len(others) < len(where)
        out.append({"name": name, "count": len(where), "message": base64.b64encode(data).decode()})

    add("RSA-SHA256, assertion", small, "rsa-sha256", "sha256", "ASSERTION")
    add("RSA-SHA256, response", small, "rsa-sha256", "sha256", "RESPONSE")
    add("RSA-SHA256, both", small, "rsa-sha256", "sha256", "ASSERTION", "RESPONSE")
    add("RSA-SHA256, assertion, PrefixList", small, "rsa-sha256", "sha256", "ASSERTION", prefixes=["xs", "samlp"])
    add("RSA-SHA384, assertion", small, "rsa-sha384", "sha384", "ASSERTION")
    add("RSA-SHA512, response", small, "rsa-sha512", "sha512", "RESPONSE")
    add("ECDSA-SHA256 on P-256, assertion", p256, "ecdsa-sha256", "sha256", "ASSERTION")
    add("ECDSA-SHA256 on P-384, response", p384, "ecdsa-sha256", "sha256", "RESPONSE")
    return out


def write(name, value):
    text = json.dumps(value, indent=2, ensure_ascii=True) + "\n"
    (HERE / name).write_text(text, encoding="ascii", newline="\n")


write("canonical.json", canonical())
write("signed.json", signed())
