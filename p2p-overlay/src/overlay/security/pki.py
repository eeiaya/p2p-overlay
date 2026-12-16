"""Выпуск сертификатов вне рабочих узлов. Закрытый ключ CA на диск не пишется."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..config import Config
from ..identity.identity import KEY_FILE, Identity

CA_FILE = "ca.crt"
CERT_FILE = "node.crt"
ID_URI = "urn:p2p-overlay:node:"
PORT_URI = "urn:p2p-overlay:port:"


def _name(value: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def _builder(subject, issuer, public_key, *, ca: bool) -> x509.CertificateBuilder:
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer.subject if issuer else subject)
            .public_key(public_key).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365 if ca else 90))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None),
                           critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=not ca, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                key_cert_sign=ca, crl_sign=ca, encipher_only=False, decipher_only=False),
                critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer.public_key() if issuer else public_key), False))


def _address(host: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


class LabCA:
    """Один доверенный корень на эксперимент. Не участвует в bootstrap и lookup."""

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()
        self.cert = _builder(_name("P2P overlay lab CA"), None, self._key.public_key(),
                             ca=True).sign(self._key, None)

    def issue(self, cfg: Config) -> Identity:
        state = Path(cfg.state_dir)
        if (state / CERT_FILE).exists() and not (state / KEY_FILE).exists():
            raise ValueError(f"{state}: restore the original identity.key before renewal")
        identity = Identity.load_or_create(state, cfg.node_id_bits)
        public = Ed25519PublicKey.from_public_bytes(identity.public_key)
        hosts = {cfg.host, cfg.advertise_host or cfg.host}
        if "127.0.0.1" in hosts:
            hosts.add("localhost")
        san = [_address(host) for host in sorted(hosts)]
        san.extend([x509.UniformResourceIdentifier(ID_URI + identity.node_id.hex()),
                    x509.UniformResourceIdentifier(PORT_URI + str(cfg.port))])
        cert = (_builder(_name(identity.node_id.hex()), self.cert, public, ca=False)
                .add_extension(x509.SubjectAlternativeName(san), False)
                .add_extension(x509.ExtendedKeyUsage([
                    ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), False)
                .sign(self._key, None))
        for name, item in ((CA_FILE, self.cert), (CERT_FILE, cert)):
            path = state / name
            tmp = path.with_suffix(".crt.tmp")
            tmp.write_bytes(item.public_bytes(Encoding.PEM))
            tmp.replace(path)
        return identity


def prepare_group(configs: list[Config], *, renew: bool = False) -> None:
    """Не менять существующий корень без явного --renew."""
    states = [Path(c.state_dir).resolve() for c in configs]
    if not states or len(states) != len(set(states)):
        raise ValueError("each node needs a distinct state_dir")
    files = [s / f for s in states for f in (CA_FILE, CERT_FILE)]
    if not renew and any(p.exists() for p in files):
        if (all(p.is_file() for p in files)
                and len({(s / CA_FILE).read_bytes() for s in states}) == 1):
            return
        raise ValueError("incomplete or mixed CA sets: stop all nodes and run "
                         "scripts/init_tls.py --renew with all configs")
    ca = LabCA()
    for cfg in configs:
        ca.issue(cfg)
