"""Blocklist / policy exports.

Currently one exporter: a Windows Defender Application Control (WDAC) base
policy that carries *deny* file rules in the kernel-mode signing scenario
(131).  The default profile denies the SilverFox staging file name
``ranchserv.jpg``; extra names and SHA-256 hashes can be added with
``--deny-name`` / ``--deny-hash``.

WDAC policies should be tested (audit mode first) on a pilot machine before
fleet deployment; use ``ConvertFrom-CIPolicy`` / ``CiTool`` on Windows to
validate and sign the XML produced here.
"""
from __future__ import annotations

import uuid
from xml.sax.saxutils import escape

NAMESPACE = uuid.UUID("6f1b1b3c-1a54-5d0e-8f42-0b7c7d9a2d10")

#: Landing artifacts of the SilverFox TrueSight stage (kernel-loadable names).
DEFAULT_DENY_NAMES = ("ranchserv.jpg",)

_NAME_RULE_PREFIX = "ID_BYOVD_DENY_NAME"
_HASH_RULE_PREFIX = "ID_BYOVD_DENY_HASH"


def _guid(seed: str) -> str:
    return "{" + str(uuid.uuid5(NAMESPACE, seed)).upper() + "}"


def policy_id_for(
    deny_names: tuple[str, ...] | list[str],
    deny_hashes: tuple[str, ...] | list[str],
    *,
    audit: bool = False,
) -> str:
    seed = "wdac|" + "|".join(sorted(deny_names)) + "||" + "|".join(sorted(deny_hashes))
    if audit:
        seed += "|audit"
    return _guid(seed)


def wdac_policy(
    *,
    deny_names: list[str] | tuple[str, ...] = (),
    deny_hashes: list[str] | tuple[str, ...] = (),
    audit: bool = False,
    unsigned_ok: bool = False,
    policy_id: str | None = None,
    friendly_name: str = "byovd-guard",
) -> str:
    """Build a WDAC base-policy XML string with kernel-mode deny rules."""
    names = sorted({n.strip() for n in deny_names if n and n.strip()})
    hashes = sorted({h.strip().upper() for h in deny_hashes if h and h.strip()})
    if not names and not hashes:
        raise ValueError("no deny rules: pass at least one deny name or hash")
    for h in hashes:
        if len(h) != 64 or any(c not in "0123456789ABCDEF" for c in h):
            raise ValueError(f"deny hash must be 64 hex characters (SHA-256): {h!r}")

    pid = policy_id or policy_id_for(names, hashes, audit=audit)

    rule_lines: list[str] = []
    if unsigned_ok:
        rule_lines.append(
            "    <Rule><Option>Enabled:Unsigned System Integrity Policy</Option></Rule>"
        )
    if audit:
        rule_lines.append("    <Rule><Option>Enabled:Audit Mode</Option></Rule>")
    rule_lines.append(
        "    <Rule><Option>Enabled:Advanced Boot Options Menu</Option></Rule>"
    )
    rule_lines.append("    <Rule><Option>Enabled:Update Policy No Reboot</Option></Rule>")

    file_rules: list[str] = []
    rule_refs: list[str] = []
    for i, name in enumerate(names, 1):
        rid = f"{_NAME_RULE_PREFIX}_{i}"
        file_rules.append(
            f'    <FileRule Id="{rid}" FriendlyName='
            f'"{escape(friendly_name)} deny-by-name: {escape(name)}" Type="Deny">\n'
            f"      <FileName>{escape(name)}</FileName>\n"
            f"    </FileRule>"
        )
        rule_refs.append(f'          <FileRuleRef RuleID="{rid}" />')
    for i, digest in enumerate(hashes, 1):
        rid = f"{_HASH_RULE_PREFIX}_{i}"
        file_rules.append(
            f'    <FileRule Id="{rid}" FriendlyName='
            f'"{escape(friendly_name)} deny-by-hash: {digest[:16]}..." Type="Deny">\n'
            f"      <Hash>{digest}</Hash>\n"
            f"    </FileRule>"
        )
        rule_refs.append(f'          <FileRuleRef RuleID="{rid}" />')

    xml = f"""<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:si-policy:0.1" PolicyType="Base Policy">
  <VersionEx>10.0.0.0</VersionEx>
  <PolicyID>{pid}</PolicyID>
  <BasePolicyID>{pid}</BasePolicyID>
  <Rules>
{chr(10).join(rule_lines)}
  </Rules>
  <FileRules>
{chr(10).join(file_rules)}
  </FileRules>
  <SigningScenarios>
    <SigningScenario Value="12" ID="ID_SIGNING_SCENARIO_1">
      <ProductSigners />
    </SigningScenario>
    <SigningScenario Value="131" ID="ID_SIGNING_SCENARIO_2">
      <ProductSigners>
        <FileRulesRef>
{chr(10).join(rule_refs)}
        </FileRulesRef>
      </ProductSigners>
    </SigningScenario>
  </SigningScenarios>
</SiPolicy>
"""
    return xml
