MODULE = {
    "name": "builtin.always_install_elevated",
    "kind": "analyzer",
    "version": "1.0.0",
    "description": "Flags AlwaysInstallElevated policy relationships emitted by collectors.",
    "tags": ["windows", "installer", "policy"],
}


def analyze(ctx):
    for source, target, data in list(ctx.graph.edges(data=True)):
        if data.get("type") != "CAN_TRIGGER_POLICY":
            continue
        text = f"{source} can trigger policy {target}. {data.get('evidence', '')}".strip()
        if "AlwaysInstallElevated" not in text:
            continue
        ctx.finding(
            severity="critical",
            title="AlwaysInstallElevated is enabled",
            description="Windows Installer policy can allow elevated MSI installation behavior when both machine and user policy are enabled.",
            evidence=text,
            remediation="Disable AlwaysInstallElevated in both HKLM and HKCU policy locations and audit software deployment requirements.",
            related=[source, target],
        )
