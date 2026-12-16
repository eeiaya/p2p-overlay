"""mTLS 1.3. Доверяем только корню стенда и проверяем NodeID по ключу сертификата."""
from __future__ import annotations

import asyncio
import secrets
import ssl
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..config import Config
from ..dht.ids import node_id_from_public_key
from ..identity.identity import KEY_FILE
from .pki import CA_FILE, CERT_FILE, ID_URI, PORT_URI

ALPN = "p2p-overlay/1"
SESSION_SIZE = 16


class AuthenticationError(ConnectionError):
    """Соединение закрывается до передачи запросов."""


@dataclass(frozen=True)
class Peer:
    node_id: bytes
    public_key: bytes
    port: int

    @classmethod
    def from_cert(cls, cert: x509.Certificate, bits: int) -> "Peer":
        key = cert.public_key()
        if not isinstance(key, Ed25519PublicKey):
            raise AuthenticationError("expected an Ed25519 identity")
        raw = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        node_id = node_id_from_public_key(raw, bits)
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            uris = san.value.get_values_for_type(x509.UniformResourceIdentifier)
            ids = [s[len(ID_URI):] for s in uris if s.startswith(ID_URI)]
            ports = [s[len(PORT_URI):] for s in uris if s.startswith(PORT_URI)]
            if ids != [node_id.hex()] or len(ports) != 1:
                raise AuthenticationError("certificate NodeID or port is invalid")
            port = int(ports[0])
            if not 0 <= port <= 65535:
                raise AuthenticationError("invalid certified port")
        except (x509.ExtensionNotFound, ValueError) as exc:
            raise AuthenticationError("malformed overlay certificate") from exc
        return cls(node_id, raw, port)

    def check(self, expected_id: bytes | None, expected_key: bytes | None = None,
              port: int | None = None) -> None:
        if expected_id is not None and self.node_id != expected_id:
            raise AuthenticationError("unexpected peer NodeID")
        if expected_key is not None and self.public_key != expected_key:
            raise AuthenticationError("unexpected peer identity key")
        # port=0 используется только для динамических портов локальных тестов.
        if port is not None and self.port and self.port != port:
            raise AuthenticationError("unexpected peer port")


@dataclass(frozen=True)
class Session:
    peer: Peer
    session_id: bytes
    version: str
    cipher: str


class TLSContexts:
    def __init__(self, cfg: Config, *, alpn: str = ALPN) -> None:
        state = Path(cfg.state_dir)
        cert, key, ca = state / CERT_FILE, state / KEY_FILE, state / CA_FILE
        if not all(p.is_file() for p in (cert, key, ca)):
            raise AuthenticationError(
                f"missing credentials in {state}. Run scripts/init_tls.py with all configs")
        self.bits = cfg.node_id_bits
        leaf = x509.load_pem_x509_certificate(cert.read_bytes())
        root = x509.load_pem_x509_certificate(ca.read_bytes())
        try:
            leaf.verify_directly_issued_by(root)
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise AuthenticationError("local certificate was not issued by this CA") from exc
        now = datetime.now(timezone.utc)
        for item in (root, leaf):
            if not item.not_valid_before_utc <= now <= item.not_valid_after_utc:
                raise AuthenticationError("certificate outside validity period: check clock or renew")
        self.local = Peer.from_cert(leaf, self.bits)
        if self.local.port != cfg.port:
            raise AuthenticationError("local port changed: renew certificates")
        self.client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        for ctx in (self.client, self.server):
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=str(ca))
            ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
            ctx.set_alpn_protocols([alpn])
            ctx.options |= ssl.OP_NO_TICKET
        self.client.check_hostname = True
        self.client.hostname_checks_common_name = False
        # Нет билетов, внешних PSK и ранней отправки. Только полное рукопожатие.
        self.server.num_tickets = 0

    async def establish(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                        *, server: bool, expected_id: bytes | None = None,
                        expected_key: bytes | None = None, port: int | None = None) -> Session:
        tls = writer.get_extra_info("ssl_object")
        if (tls is None or tls.version() != "TLSv1.3" or tls.session_reused
                or tls.selected_alpn_protocol() != ALPN):
            raise AuthenticationError("full overlay TLS 1.3 handshake required")
        der = tls.getpeercert(binary_form=True)
        if not der:
            raise AuthenticationError("missing peer certificate")
        peer = Peer.from_cert(x509.load_der_x509_certificate(der), self.bits)
        peer.check(expected_id, expected_key, port)
        if server:
            session_id = secrets.token_bytes(SESSION_SIZE)
            writer.write(session_id)
            await writer.drain()
        else:
            # Сервер отвечает только после проверки клиентского сертификата.
            try:
                session_id = await reader.readexactly(SESSION_SIZE)
            except asyncio.IncompleteReadError as exc:
                raise AuthenticationError("peer rejected authentication") from exc
        return Session(peer, session_id, tls.version(), tls.cipher()[0])
