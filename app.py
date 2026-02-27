import base64
import hashlib
import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict
from typing import Dict, List, Optional, Set

import requests
import streamlit as st


USER_AGENT = "AssetMapper/1.0"


@dataclass
class AssetRecord:
    source: str
    method: str
    value: str
    raw: Optional[dict] = None


class AssetMapper:
    def __init__(self, hunter_api_key: str, quake_api_key: str, timeout: int = 15):
        self.hunter_api_key = hunter_api_key.strip()
        self.quake_api_key = quake_api_key.strip()
        self.timeout = timeout

    def search(self, target: str) -> List[AssetRecord]:
        target = target.strip()
        records: List[AssetRecord] = []

        records.extend(self._local_methods(target))

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(self._hunter_methods, target),
                pool.submit(self._quake_methods, target),
            ]
            for future in futures:
                try:
                    records.extend(future.result())
                except Exception as exc:
                    records.append(
                        AssetRecord(
                            source="system",
                            method="error",
                            value=str(exc),
                        )
                    )

        return self._dedupe(records)

    def _headers(self) -> Dict[str, str]:
        return {"User-Agent": USER_AGENT}

    def _local_methods(self, target: str) -> List[AssetRecord]:
        items: List[AssetRecord] = []

        ips = self._resolve_ips(target)
        for ip in ips:
            items.append(AssetRecord(source="local", method="dns_ip", value=ip))

        cert_subject = self._ssl_subject(target)
        if cert_subject:
            items.append(AssetRecord(source="local", method="ssl_subject", value=cert_subject))

        return items

    def _hunter_methods(self, target: str) -> List[AssetRecord]:
        if not self.hunter_api_key:
            return []

        items: List[AssetRecord] = []
        domain = self._to_domain(target)

        if domain:
            subdomains_url = "https://hunter.qianxin.com/openApi/search"
            query = f'domain="{domain}"'
            params = {
                "api-key": self.hunter_api_key,
                "search": base64.urlsafe_b64encode(query.encode()).decode(),
                "page": 1,
                "page_size": 20,
                "is_web": 1,
            }
            resp = requests.get(subdomains_url, params=params, headers=self._headers(), timeout=self.timeout)
            data = resp.json()
            for item in data.get("data", {}).get("arr", []):
                host = item.get("domain") or item.get("url") or ""
                if host:
                    items.append(AssetRecord(source="hunter", method="subdomain", value=host, raw=item))

        icon_hash = self._favicon_mmh3(target)
        if icon_hash:
            query = f'web.icon="{icon_hash}"'
            params = {
                "api-key": self.hunter_api_key,
                "search": base64.urlsafe_b64encode(query.encode()).decode(),
                "page": 1,
                "page_size": 20,
                "is_web": 1,
            }
            resp = requests.get("https://hunter.qianxin.com/openApi/search", params=params, headers=self._headers(), timeout=self.timeout)
            data = resp.json()
            for item in data.get("data", {}).get("arr", []):
                host = item.get("url") or item.get("domain") or ""
                if host:
                    items.append(AssetRecord(source="hunter", method="icon", value=host, raw=item))

        return items

    def _quake_methods(self, target: str) -> List[AssetRecord]:
        if not self.quake_api_key:
            return []

        items: List[AssetRecord] = []
        domain = self._to_domain(target)

        headers = {
            "X-QuakeToken": self.quake_api_key,
            "Content-Type": "application/json",
            **self._headers(),
        }

        if domain:
            payload = {
                "query": f'domain:"{domain}"',
                "start": 0,
                "size": 20,
                "ignore_cache": False,
            }
            resp = requests.post("https://quake.360.net/api/v3/search/quake_service", headers=headers, data=json.dumps(payload), timeout=self.timeout)
            data = resp.json()
            for item in data.get("data", []):
                value = item.get("service", {}).get("http", {}).get("host") or item.get("ip") or ""
                if value:
                    items.append(AssetRecord(source="quake", method="subdomain", value=value, raw=item))

        ssl_payload = {
            "query": f'cert.subject_cn:"{domain or target}"',
            "start": 0,
            "size": 20,
            "ignore_cache": False,
        }
        resp = requests.post("https://quake.360.net/api/v3/search/quake_service", headers=headers, data=json.dumps(ssl_payload), timeout=self.timeout)
        data = resp.json()
        for item in data.get("data", []):
            value = item.get("ip") or ""
            if value:
                items.append(AssetRecord(source="quake", method="ssl", value=value, raw=item))

        return items

    @staticmethod
    def _to_domain(target: str) -> Optional[str]:
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", target):
            return None
        return target.split(":")[0].lower()

    @staticmethod
    def _resolve_ips(target: str) -> Set[str]:
        try:
            _, _, ips = socket.gethostbyname_ex(target)
            return set(ips)
        except socket.gaierror:
            return set()

    @staticmethod
    def _ssl_subject(target: str) -> Optional[str]:
        import ssl

        host = target.split(":")[0]
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, 443), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
            subject = cert.get("subject", [])
            pairs = ["=".join(x[0]) for x in subject if x]
            return ",".join(pairs) if pairs else None
        except Exception:
            return None

    def _favicon_mmh3(self, target: str) -> Optional[str]:
        host = target if target.startswith("http") else f"https://{target}"
        for path in ["/favicon.ico", "/"]:
            try:
                resp = requests.get(host.rstrip("/") + path, headers=self._headers(), timeout=6)
                if resp.status_code == 200 and resp.content:
                    digest = hashlib.md5(resp.content).hexdigest()
                    return digest
            except Exception:
                continue
        return None

    @staticmethod
    def _dedupe(records: List[AssetRecord]) -> List[AssetRecord]:
        seen = set()
        out: List[AssetRecord] = []
        for r in records:
            key = (r.method, r.value)
            if key in seen:
                continue
            seen.add(key)
            out.append(r)
        return out


def render():
    st.set_page_config(page_title="资产测绘助手", page_icon="🛰️", layout="wide")
    st.title("🛰️ 资产测绘助手（Hunter + Quake 聚合）")
    st.caption("输入 IP 或域名，自动进行子域名、DNS、Icon、SSL 维度测绘，并合并去重。")

    with st.sidebar:
        st.subheader("API 配置")
        hunter_key = st.text_input("Hunter API Key", type="password")
        quake_key = st.text_input("Quake API Key", type="password")
        timeout = st.slider("请求超时（秒）", min_value=5, max_value=30, value=15)

    target = st.text_input("目标（IP 或域名）", placeholder="example.com 或 1.1.1.1")
    run = st.button("开始测绘", type="primary")

    if run:
        if not target.strip():
            st.warning("请先输入目标。")
            return

        mapper = AssetMapper(hunter_key, quake_key, timeout=timeout)
        with st.spinner("正在采集，请稍候..."):
            records = mapper.search(target)

        if not records:
            st.info("未获取到结果。请检查 API key 或更换目标。")
            return

        table = [asdict(r) for r in records]
        st.success(f"共 {len(records)} 条（已去重）")
        st.dataframe(table, use_container_width=True)

        by_method: Dict[str, int] = {}
        for r in records:
            by_method[r.method] = by_method.get(r.method, 0) + 1
        st.subheader("结果汇总")
        st.bar_chart(by_method)

        st.download_button(
            "下载 JSON",
            data=json.dumps(table, ensure_ascii=False, indent=2),
            file_name=f"asset_map_{target.replace('.', '_')}.json",
            mime="application/json",
        )


if __name__ == "__main__":
    render()
