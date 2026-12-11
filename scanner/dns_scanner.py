"""Module 5: DNS Security — inspects A, AAAA, CNAME, MX, TXT, SPF, DMARC, optional DKIM, and DNSSEC indicators."""

from __future__ import annotations

import ipaddress

import dns.flags
import dns.name
import dns.rdatatype
import dns.resolver

from config.constants import Category, Confidence, FindingStatus, Severity
from scanner.base import Finding, ScanContext, sanitize_evidence


def _query_records(resolver: dns.resolver.Resolver, qname: str, rdtype: str) -> list[str]:
    try:
        answer = resolver.resolve(qname, rdtype)
        return [rdata.to_text().strip('"') for rdata in answer]
    except Exception:
        return []


def _registrable_domain(hostname: str) -> str:
    """Best-effort parent domain extraction for DMARC/SPF when scanning subdomains (e.g. www.example.com)."""
    parts = hostname.split(".")
    if len(parts) <= 2:
        return hostname
    if parts[0] == "www":
        return ".".join(parts[1:])
    return hostname


def run_dns_scan(context: ScanContext) -> list[Finding]:
    """Assess DNS records, SPF, DMARC, explicit-selector DKIM, and DNSSEC indicators."""
    target = context.config.target
    hostname = target.hostname
    mod = "dns_scanner"
    findings: list[Finding] = []

    # If target is a raw IP address, DNS domain records are not applicable
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return [
            Finding(
                id="dns_records_overview",
                name="DNS Records Overview",
                category=Category.DNS,
                status=FindingStatus.NOT_APPLICABLE,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component="DNS Target",
                evidence=f"Target '{hostname}' is an IP literal.",
                expected_behavior="Domain-level DNS records (SPF, DMARC, DNSSEC) apply to hostnames.",
                observed_behavior="IP literal target; DNS domain checks skipped.",
                explanation_id="dns_spf",
                short_summary="DNS domain checks do not apply when scanning a raw IP address.",
                recommended_remediation="Scan the site using its domain name to evaluate SPF, DMARC, and DNSSEC.",
                verification_instructions="N/A for IP literal.",
                layer="DNS",
                scanner_module=mod,
            )
        ]
    except ValueError:
        pass

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 2.5

    domain = _registrable_domain(hostname)
    a_recs = _query_records(resolver, hostname, "A")
    aaaa_recs = _query_records(resolver, hostname, "AAAA")
    cname_recs = _query_records(resolver, hostname, "CNAME")
    mx_recs = _query_records(resolver, domain, "MX")
    txt_recs = _query_records(resolver, domain, "TXT")

    overview_evidence = (
        f"Host: {hostname} (Mail/Policy domain queried: {domain})\n"
        f"A: {', '.join(a_recs) or 'none'} | AAAA: {', '.join(aaaa_recs) or 'none'} | "
        f"CNAME: {', '.join(cname_recs) or 'none'}\n"
        f"MX: {', '.join(mx_recs[:5]) or 'none'} | TXT count: {len(txt_recs)}"
    )

    findings.append(
        Finding(
            id="dns_records_overview",
            name="DNS Records Inventory (A / AAAA / CNAME / MX / TXT)",
            category=Category.DNS,
            status=FindingStatus.PASS if (a_recs or aaaa_recs or cname_recs) else FindingStatus.WARNING,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            affected_component=f"DNS Zone ({hostname})",
            evidence=sanitize_evidence(overview_evidence, 600),
            expected_behavior="Clean, intentional public DNS records without stale dangling CNAMEs.",
            observed_behavior=f"Resolved {len(a_recs)} A, {len(aaaa_recs)} AAAA, {len(cname_recs)} CNAME, {len(mx_recs)} MX, {len(txt_recs)} TXT records.",
            explanation_id="dns_records_overview",
            short_summary=f"DNS inventory retrieved for {hostname} ({len(a_recs)} A, {len(aaaa_recs)} AAAA, {len(mx_recs)} MX).",
            recommended_remediation="Periodically audit CNAME and MX records to remove unused third-party pointers.",
            verification_instructions=f"Run: dig {hostname} ANY +noall +answer",
            layer="DNS",
            scanner_module=mod,
        )
    )

    # SPF inspection
    spf_recs = [t for t in txt_recs if t.lower().startswith("v=spf1")]
    if not spf_recs:
        findings.append(
            Finding(
                id="dns_spf",
                name="SPF Email Authentication Record",
                category=Category.DNS,
                status=FindingStatus.FAIL if mx_recs else FindingStatus.WARNING,
                severity=Severity.MEDIUM if mx_recs else Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component=f"TXT Record ({domain})",
                evidence=f"No v=spf1 TXT record found for {domain}. MX present: {bool(mx_recs)}.",
                expected_behavior="A single v=spf1 TXT record ending with -all or ~all.",
                observed_behavior="No SPF record observed.",
                explanation_id="dns_spf",
                short_summary="No SPF record was found, making it easier for attackers to spoof emails from this domain.",
                recommended_remediation="Publish a TXT SPF record listing authorized mail servers and ending with -all (or ~all during rollout).",
                verification_instructions=f"Run: dig TXT {domain} +short",
                layer="DNS",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    elif len(spf_recs) > 1 or any("+all" in r.lower() for r in spf_recs):
        findings.append(
            Finding(
                id="dns_spf",
                name="SPF Email Authentication Record",
                category=Category.DNS,
                status=FindingStatus.FAIL,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                affected_component=f"TXT Record ({domain})",
                evidence=sanitize_evidence(" | ".join(spf_recs)),
                expected_behavior="Exactly one v=spf1 record without '+all'.",
                observed_behavior="Multiple SPF records or permissive '+all' detected.",
                explanation_id="dns_spf",
                short_summary="SPF configuration is invalid or overly permissive (+all or duplicate records).",
                recommended_remediation="Consolidate into a single v=spf1 TXT record and replace +all with -all or ~all.",
                verification_instructions=f"Run: dig TXT {domain} +short",
                layer="DNS",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    else:
        spf_val = spf_recs[0]
        strict = "-all" in spf_val.lower() or "~all" in spf_val.lower()
        findings.append(
            Finding(
                id="dns_spf",
                name="SPF Email Authentication Record",
                category=Category.DNS,
                status=FindingStatus.PASS if strict else FindingStatus.WARNING,
                severity=Severity.INFO if strict else Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component=f"TXT Record ({domain})",
                evidence=sanitize_evidence(spf_val),
                expected_behavior="SPF record ending in -all or ~all.",
                observed_behavior=f"SPF record observed: {sanitize_evidence(spf_val)}",
                explanation_id="dns_spf",
                short_summary="SPF record is published to authorize legitimate email senders.",
                recommended_remediation="Prefer '-all' once all legitimate senders are confirmed.",
                verification_instructions=f"Run: dig TXT {domain} +short",
                layer="DNS",
                scanner_module=mod,
            )
        )

    # DMARC inspection
    dmarc_recs = _query_records(resolver, f"_dmarc.{domain}", "TXT")
    dmarc_vals = [r for r in dmarc_recs if r.lower().startswith("v=dmarc1")]
    if not dmarc_vals:
        findings.append(
            Finding(
                id="dns_dmarc",
                name="DMARC Email Policy",
                category=Category.DNS,
                status=FindingStatus.FAIL if mx_recs else FindingStatus.WARNING,
                severity=Severity.MEDIUM if mx_recs else Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component=f"_dmarc.{domain}",
                evidence=f"No DMARC TXT record found at _dmarc.{domain}.",
                expected_behavior="DMARC TXT record at _dmarc.<domain> with p=quarantine or p=reject.",
                observed_behavior="DMARC record is missing.",
                explanation_id="dns_dmarc",
                short_summary="No DMARC record was found, leaving domain spoofing enforcement unconfigured.",
                recommended_remediation=f"Publish a DMARC record at _dmarc.{domain}, e.g., v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}.",
                verification_instructions=f"Run: dig TXT _dmarc.{domain} +short",
                layer="DNS",
                scanner_module=mod,
                remediation_priority="Medium Priority",
            )
        )
    else:
        dmarc = dmarc_vals[0]
        lower_dmarc = dmarc.lower()
        if "p=none" in lower_dmarc:
            findings.append(
                Finding(
                    id="dns_dmarc",
                    name="DMARC Email Policy",
                    category=Category.DNS,
                    status=FindingStatus.WARNING,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_component=f"_dmarc.{domain}",
                    evidence=sanitize_evidence(dmarc),
                    expected_behavior="DMARC policy set to p=quarantine or p=reject.",
                    observed_behavior="DMARC is in monitoring-only mode (p=none).",
                    explanation_id="dns_dmarc",
                    short_summary="DMARC is configured in monitoring mode (p=none) and does not block spoofed emails yet.",
                    recommended_remediation="Review DMARC aggregate reports, then upgrade policy from p=none to p=quarantine or p=reject.",
                    verification_instructions=f"Run: dig TXT _dmarc.{domain} +short",
                    layer="DNS",
                    scanner_module=mod,
                    remediation_priority="Recommended Improvements",
                )
            )
        else:
            findings.append(
                Finding(
                    id="dns_dmarc",
                    name="DMARC Email Policy",
                    category=Category.DNS,
                    status=FindingStatus.PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_component=f"_dmarc.{domain}",
                    evidence=sanitize_evidence(dmarc),
                    expected_behavior="Enforcing DMARC policy (p=quarantine or p=reject).",
                    observed_behavior=f"Enforcing DMARC record found: {sanitize_evidence(dmarc)}",
                    explanation_id="dns_dmarc",
                    short_summary="DMARC is configured to enforce protection against domain spoofing.",
                    recommended_remediation="Continue monitoring DMARC reports.",
                    verification_instructions=f"Run: dig TXT _dmarc.{domain} +short",
                    layer="DNS",
                    scanner_module=mod,
                )
            )

    # DKIM inspection — ONLY if selector is explicitly known!
    selector = (context.config.dkim_selector or "").strip()
    if selector:
        dkim_qname = f"{selector}._domainkey.{domain}"
        dkim_recs = _query_records(resolver, dkim_qname, "TXT")
        if dkim_recs:
            findings.append(
                Finding(
                    id="dns_dkim",
                    name="DKIM Public Key Record",
                    category=Category.DNS,
                    status=FindingStatus.PASS,
                    severity=Severity.INFO,
                    confidence=Confidence.HIGH,
                    affected_component=dkim_qname,
                    evidence=sanitize_evidence(" | ".join(dkim_recs)),
                    expected_behavior="Valid DKIM public key TXT record for the configured selector.",
                    observed_behavior=f"DKIM record found for selector '{selector}'.",
                    explanation_id="dns_dkim",
                    short_summary=f"DKIM record verified for explicitly provided selector '{selector}'.",
                    recommended_remediation="Rotate DKIM keys periodically.",
                    verification_instructions=f"Run: dig TXT {dkim_qname} +short",
                    layer="DNS",
                    scanner_module=mod,
                )
            )
        else:
            findings.append(
                Finding(
                    id="dns_dkim",
                    name="DKIM Public Key Record",
                    category=Category.DNS,
                    status=FindingStatus.FAIL,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_component=dkim_qname,
                    evidence=f"No TXT record found at {dkim_qname}.",
                    expected_behavior="DKIM TXT record published for the specified selector.",
                    observed_behavior=f"No DKIM key found for selector '{selector}'.",
                    explanation_id="dns_dkim",
                    short_summary=f"No DKIM record was found for provided selector '{selector}'.",
                    recommended_remediation="Verify your email provider's exact DKIM selector and publish the TXT record.",
                    verification_instructions=f"Run: dig TXT {dkim_qname} +short",
                    layer="DNS",
                    scanner_module=mod,
                    remediation_priority="Recommended Improvements",
                )
            )
    else:
        findings.append(
            Finding(
                id="dns_dkim",
                name="DKIM Public Key Record",
                category=Category.DNS,
                status=FindingStatus.NOT_TESTED,
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                affected_component=f"<selector>._domainkey.{domain}",
                evidence="DKIM selector was not supplied; DKIM selectors are private/provider-specific.",
                expected_behavior="DKIM key record published for active mail selectors.",
                observed_behavior="Not tested because DKIM selector is unknown.",
                explanation_id="dns_dkim",
                short_summary="DKIM was not tested because no DKIM selector was provided (not reported as missing).",
                recommended_remediation="Provide your mail provider's DKIM selector in Scan Options to verify DKIM.",
                verification_instructions=f"Run: dig TXT <your-selector>._domainkey.{domain} +short",
                layer="DNS",
                scanner_module=mod,
            )
        )

    # DNSSEC indicator check (DNSKEY / DS)
    dnskey = _query_records(resolver, domain, "DNSKEY")
    ds_recs = _query_records(resolver, domain, "DS")
    if dnskey or ds_recs:
        findings.append(
            Finding(
                id="dns_dnssec",
                name="DNSSEC Signing Indicators",
                category=Category.DNS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component=f"DNSSEC ({domain})",
                evidence=f"DNSKEY records: {len(dnskey)}, DS records: {len(ds_recs)}",
                expected_behavior="DNSSEC DNSKEY and DS records published for cryptographic DNS integrity.",
                observed_behavior="DNSSEC signing records observed.",
                explanation_id="dns_dnssec",
                short_summary="DNSSEC records (DNSKEY/DS) are published for this domain.",
                recommended_remediation="Maintain DNSSEC key rollover procedures.",
                verification_instructions=f"Run: dig +dnssec {domain} A",
                layer="DNS",
                scanner_module=mod,
            )
        )
    else:
        findings.append(
            Finding(
                id="dns_dnssec",
                name="DNSSEC Signing Indicators",
                category=Category.DNS,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                affected_component=f"DNSSEC ({domain})",
                evidence=f"No DNSKEY or DS records returned for {domain}.",
                expected_behavior="DNSSEC enabled at DNS host and registrar.",
                observed_behavior="No DNSSEC records observed.",
                explanation_id="dns_dnssec",
                short_summary="DNSSEC signing records were not observed; DNS responses lack cryptographic signatures.",
                recommended_remediation="Enable DNSSEC with your DNS provider and upload DS records to your domain registrar.",
                verification_instructions=f"Run: dig +dnssec {domain} DNSKEY",
                layer="DNS",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )

    # CAA (Certification Authority Authorization) record check
    caa_recs = _query_records(resolver, domain, "CAA")
    if caa_recs:
        findings.append(
            Finding(
                id="dns_caa",
                name="DNS CAA (Certificate Authority Authorization)",
                category=Category.DNS,
                status=FindingStatus.PASS,
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                affected_component=f"CAA Record ({domain})",
                evidence=sanitize_evidence(" | ".join(caa_recs)),
                expected_behavior="CAA DNS records restrict which Certificate Authorities may issue TLS certificates for the domain.",
                observed_behavior=f"Published {len(caa_recs)} CAA record(s).",
                explanation_id="dns_caa",
                short_summary="CAA records are published to restrict unauthorized TLS certificate issuance.",
                recommended_remediation="Keep CAA records aligned with your active TLS certificate providers.",
                verification_instructions=f"Run: dig CAA {domain} +short",
                layer="DNS",
                scanner_module=mod,
            )
        )
    else:
        findings.append(
            Finding(
                id="dns_caa",
                name="DNS CAA (Certificate Authority Authorization)",
                category=Category.DNS,
                status=FindingStatus.WARNING,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_component=f"CAA Record ({domain})",
                evidence=f"No CAA records found for {domain}.",
                expected_behavior="CAA DNS record specifying authorized CAs (e.g., letsencrypt.org, digicert.com).",
                observed_behavior="No CAA record published; any publicly trusted CA can issue certificates upon validation.",
                explanation_id="dns_caa",
                short_summary="No DNS CAA record was found, leaving TLS certificate issuance unrestricted across CAs.",
                recommended_remediation=f'Publish a DNS CAA record for {domain}, e.g.: 0 issue "letsencrypt.org".',
                verification_instructions=f"Run: dig CAA {domain} +short",
                layer="DNS",
                scanner_module=mod,
                remediation_priority="Recommended Improvements",
            )
        )

    return findings
