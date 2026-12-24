"""Network safety gate for lab traffic generation (reads configs/project_config.yaml)."""

from __future__ import annotations

import ipaddress
from typing import Any

from src.common.config import default_config
from src.m4_adaptive_policy.state_action_space import ensure_sandbox_only


class LabSafetyError(RuntimeError):
    """Raised when traffic would leave the isolated host-only lab."""


def lab_network(cfg: dict[str, Any] | None = None) -> ipaddress.IPv4Network:
    cfg = cfg or default_config()
    net = ipaddress.ip_network(cfg["lab"]["network_cidr"], strict=True)
    if not isinstance(net, ipaddress.IPv4Network) or not net.is_private:
        raise LabSafetyError(f"lab.network_cidr must be a private IPv4 subnet, got {net}.")
    return net


def ensure_in_lab(address: str, cfg: dict[str, Any] | None = None) -> str:
    """Return ``address`` if it is an IPv4 inside the lab subnet, else raise."""
    cfg = cfg or default_config()
    ensure_sandbox_only(cfg)
    try:
        ip = ipaddress.ip_address(str(address).strip())
    except ValueError as exc:
        raise LabSafetyError(f"'{address}' is not a literal IP address (hostnames are refused).") from exc
    if ip not in lab_network(cfg):
        raise LabSafetyError(f"{ip} is outside the lab network {lab_network(cfg)}; refusing.")
    return str(ip)


def validate_lab_config(cfg: dict[str, Any] | None = None) -> None:
    """Check honeypot and attacker hosts all sit inside the lab subnet."""
    cfg = cfg or default_config()
    lab = cfg["lab"]
    ensure_in_lab(lab["honeypot_host"], cfg)
    if not lab["attacker_hosts"]:
        raise LabSafetyError("lab.attacker_hosts must not be empty.")
    for host in lab["attacker_hosts"]:
        ensure_in_lab(host, cfg)
