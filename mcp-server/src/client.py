import base64
import os
import ssl
from pathlib import Path
from typing import Dict, Optional, Tuple, Union
from elasticsearch import AsyncElasticsearch
from dotenv import load_dotenv

MCP_SERVER_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(MCP_SERVER_ROOT / ".env", override=True)
load_dotenv()


def _resolve_ca_cert_path(raw_path: Optional[str]) -> Optional[Path]:
    """Resolve an absolute or mcp-server-relative CA certificate path if it exists."""
    if not raw_path:
        return None
    p = Path(raw_path)
    if p.exists():
        return p
    rel = MCP_SERVER_ROOT / raw_path
    if rel.exists():
        return rel
    return None


def _build_ssl_context(ca_cert_path: Path) -> ssl.SSLContext:
    """Build a verified SSLContext for internal Elastic CA certs (compatible with Python 3.13+/OpenSSL 3)."""
    ctx = ssl.create_default_context(cafile=str(ca_cert_path))
    strict_flag = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if strict_flag:
        ctx.verify_flags &= ~strict_flag
    return ctx


class ElasticClientManager:
    """Manages an async Elasticsearch client session with least-privilege API key and TLS support."""

    def __init__(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        api_key: Optional[str] = None,
        use_ssl: bool = False,
        verify_ssl: Optional[bool] = None,
        ca_certs: Optional[str] = None,
    ):
        self.host = host or os.getenv("ELASTIC_HOST", "localhost")
        self.port = port or int(os.getenv("ELASTIC_PORT", "9200"))
        self.username = username or os.getenv("ELASTIC_USER", "elastic")
        self.password = password if password is not None else os.getenv("ELASTIC_PASSWORD", "")
        self.api_key = api_key if api_key is not None else os.getenv("ELASTIC_API_KEY", "").strip() or None
        self.use_ssl = use_ssl or (os.getenv("ELASTIC_USE_SSL", "false").lower() == "true")
        self.ca_certs = ca_certs or os.getenv("ELASTIC_CA_CERT", "").strip() or None

        if verify_ssl is not None:
            self.verify_ssl = verify_ssl
        else:
            env_verify = os.getenv("ELASTIC_VERIFY_SSL", "").strip().lower()
            if env_verify in ("true", "1", "yes"):
                self.verify_ssl = True
            elif env_verify in ("false", "0", "no"):
                self.verify_ssl = False
            else:
                self.verify_ssl = bool(self.use_ssl)

        scheme = "https" if self.use_ssl else "http"
        self.url = f"{scheme}://{self.host}:{self.port}"

        self.kibana_host = os.getenv("KIBANA_HOST") or self.host
        self.kibana_port = int(os.getenv("KIBANA_PORT", "5601"))
        self.kibana_use_ssl = os.getenv("KIBANA_USE_SSL", "false").lower() == "true"
        self.kibana_ca_cert = os.getenv("KIBANA_CA_CERT", "").strip() or self.ca_certs
        kbn_scheme = "https" if self.kibana_use_ssl else "http"
        self.kibana_base_url = f"{kbn_scheme}://{self.kibana_host}:{self.kibana_port}"
        self._client: Optional[AsyncElasticsearch] = None

    @property
    def kibana_ssl_verify(self) -> Union[bool, ssl.SSLContext]:
        """Return httpx-compatible `verify` value for Kibana HTTPS connections."""
        if not self.kibana_use_ssl:
            return False
        ca_path = _resolve_ca_cert_path(self.kibana_ca_cert)
        if ca_path is not None:
            return _build_ssl_context(ca_path)
        return os.getenv("KIBANA_VERIFY_SSL", "false").lower() == "true"

    def _encoded_api_key(self) -> Optional[str]:
        """Return base64-encoded API key suitable for `Authorization: ApiKey <encoded>`."""
        if not self.api_key:
            return None
        if ":" in self.api_key:
            return base64.b64encode(self.api_key.encode("utf-8")).decode("ascii")
        return self.api_key

    def get_kibana_auth_headers(self) -> Tuple[Dict[str, str], Optional[Tuple[str, str]]]:
        """Build headers and optional Basic Auth tuple for Kibana API calls (prefers least-privilege API Key)."""
        headers: Dict[str, str] = {"kbn-xsrf": "true", "Content-Type": "application/json"}
        encoded = self._encoded_api_key()
        if encoded:
            headers["Authorization"] = f"ApiKey {encoded}"
            return headers, None
        return headers, (self.username, self.password)

    def get_client(self) -> AsyncElasticsearch:
        if self._client is None:
            kwargs: Dict[str, object] = {
                "hosts": [self.url],
                "verify_certs": self.verify_ssl,
            }
            if self.use_ssl:
                ca_path = _resolve_ca_cert_path(self.ca_certs)
                if ca_path is not None and self.verify_ssl:
                    kwargs["ssl_context"] = _build_ssl_context(ca_path)
            if self.api_key:
                if ":" in self.api_key:
                    key_id, key_secret = self.api_key.split(":", 1)
                    kwargs["api_key"] = (key_id, key_secret)
                else:
                    kwargs["api_key"] = self.api_key
            else:
                kwargs["basic_auth"] = (self.username, self.password)
            self._client = AsyncElasticsearch(**kwargs)
        return self._client

    async def close(self):
        if self._client is not None:
            await self._client.close()
            self._client = None
