"""Pinned identities for the closed Python security-rule policy.

3.0.0 added three rules the author's review of 2026-09-15 promoted from the
development policy: `AEGIS.PYTHON.CWE-427.SYS-PATH@1.0.0`,
`AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL@1.0.0` and
`AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ@1.1.0`
(docs/delivery/rule-review-package-2026-09-14.md). The three rules of 2.0.0
are unchanged. 4.0.0 adds the five remaining Top-10 rules after the project
owner's non-independent review of 2026-09-20 approved their bounded claims with
conditions recorded in
`docs/delivery/top10-remaining-rule-review-package-2026-09-15.md`.
4.1.0 records the separate independent review by ฮาซัน บินหะยีมะสมาน and
binds that review into the five manifests without changing their definitions
or versions.

Two registries are pinned. `CLI_RULE_POLICY_REGISTRY_ID` and
`CLI_RULE_POLICY_MANIFEST_LOCKS` are the 2.0.0 base registry built by
`cli_default_rule_registry`, a file the frozen corpus v2 review packet cites by
digest and which therefore does not change. `CLI_REVIEWED_RULE_REGISTRY_ID` and
`CLI_REVIEWED_RULE_MANIFEST_LOCKS` are the 4.1.0 registry built on top of it by
`cli_reviewed_rule_registry`. The 2.0.0 and 3.0.0 config ids are retained, so
reports produced under either earlier reviewed policy are still recognised as
reviewed.
"""

from typing import Final

CLI_RULE_POLICY_ID: Final[str] = "aegis.local.python-security-policy"
CLI_RULE_POLICY_VERSION: Final[str] = "4.1.0"
CLI_RULE_POLICY_REGISTRY_ID: Final[str] = (
    "219ff3d0e59b45ecdb1f73ef84b959aa22cb043cd8376a31e31a429ac8be80a6"
)
# The verification config is unchanged in 4.1.0 because the independently
# reviewed rule definitions and versions are byte-for-byte those of 4.0.0.
CLI_RULE_POLICY_CONFIG_ID: Final[str] = (
    "cd47662a79c788f2cc3921a973b1763b2a8af7d9230b7f187acaafdde9878713"
)
CLI_RULE_POLICY_3_0_0_CONFIG_ID: Final[str] = (
    "3581ca3e94bc17e106033df09da2aec5e5fc7c46674ce63379974540a4fd2185"
)
# Policy 2.0.0 (three rules, project verification schema 0.3.0), the frozen
# candidate's policy. Previous value at schema 0.2.0:
# c4ba4b0d4e5c52ae0a158822a59050c2982e82ce0c693c18e6479393d8a53eb9
CLI_RULE_POLICY_2_0_0_CONFIG_ID: Final[str] = (
    "ce0f60616153d7e890cc2fad39cd87e99c24a93377e5887b73168b72965764f4"
)
CLI_RULE_POLICY_MANIFEST_LOCKS: Final[
    tuple[tuple[str, str, str, str], ...]
] = (
    (
        "AEGIS.PYTHON.CWE-78.INTERPROCEDURAL-SHELL-COMMAND",
        "2.0.0",
        "63e90614fd979cb40f1eab6f1a5402be2a921eb9cb5e9def51669dd80ce7583d",
        "82e9584460d615e3b5ba462007973f98d5872a8174a23d8094e6d47d40afca7a",
    ),
    (
        "AEGIS.PYTHON.CWE-78.OS-SYSTEM",
        "1.0.0",
        "bb5c691dd56a6b0551872227326351f80980a17588624fc507623cbf64c0cf84",
        "8300b077133c66371459aa9dbc248e3f5f3e1d6893f25c491f8af2af8cd3318c",
    ),
    (
        "AEGIS.PYTHON.CWE-94.EVAL-EXEC",
        "1.0.0",
        "d80d06c96b08db87504a8a51dd36d88638e7389b7a71adf734664e1aeb789dee",
        "e0d6552bb44930cd401fd367254b903ceed4a63a9fb9150c67cac027726e5011",
    ),
)
CLI_REVIEWED_RULE_REGISTRY_ID: Final[str] = (
    "233c76b465ded64e9e163dff47d30a8ddbaa5e1ebf4f6b5a39fadd78e20fdd8a"
)
CLI_REVIEWED_RULE_MANIFEST_LOCKS: Final[
    tuple[tuple[str, str, str, str], ...]
] = (
    (
        "AEGIS.PYTHON.CWE-22.FILE-OPEN",
        "1.1.0",
        "defe3f5e5e68519b05c50a6ebb63f8ec861292c8306219c840951bae71015162",
        "8a5f207e740beb525d1c963a836b9e1139bb84e324698c17969c5735257e922e",
    ),
    (
        "AEGIS.PYTHON.CWE-259.HARDCODED-CREDENTIAL",
        "1.0.0",
        "5b7b6cb9ae818176478b0e5fbb3dadab3de8ce7b3171d86305779b8c4c6f0e06",
        "723d2d15eb1d80a7444a9bd8b1bf836f2b5423cee2284f92c6f35bc9183e2c03",
    ),
    (
        "AEGIS.PYTHON.CWE-330.MODULE-RANDOM-STORE",
        "1.0.0",
        "64d3c59ae6937ae6ff74ded8eae3524835949317a201c94d57f1de713ddd1443",
        "f600e67bd54bdcc5047001d8bb39028e85411bd69718f9955b587560c125929f",
    ),
    (
        "AEGIS.PYTHON.CWE-427.SYS-PATH",
        "1.0.0",
        "cf990452e5ce7f35fb0bc730e3dfd638b2000e9edeeea725a71172e37db9e0cf",
        "8753cf45abf34f1f6027d0fa8ea62358a200a0f3ba5b477bd63610a3f9337e65",
    ),
    (
        "AEGIS.PYTHON.CWE-457.UNINITIALIZED-READ",
        "1.1.0",
        "21796f3606170c25cad2169e9b1f21164051e308b6fefcef7f104f054b842988",
        "74ae69f99ad8bf456b203ce0cef9ce2f2f4004ccd4735ceb64ff20e663f91809",
    ),
    (
        "AEGIS.PYTHON.CWE-772.RESOURCE-RELEASE",
        "1.1.0",
        "1cf1d7daec6ab0f3785d3bd7caf3183bbf14bb42b1b3eb0a8d2d3f3d95253fd2",
        "651ba4ea54dedeb3f787cd0ff3031ee7f3788a75844130b26d9fbc445de3cfc1",
    ),
    *CLI_RULE_POLICY_MANIFEST_LOCKS[:2],
    (
        "AEGIS.PYTHON.CWE-79.RESPONSE-RETURN",
        "1.0.0",
        "c809a81456a79620a54a595052ab801b926d0e5e769a68a0ee0842f1552f2d51",
        "7ba9fcc0d3a092971a540e4e9e3edf7e435165245a0eabb0abd72aaedd1c0f1a",
    ),
    (
        "AEGIS.PYTHON.CWE-89.CURSOR-EXECUTE",
        "1.0.0",
        "e8319ca2a44a67f06581512a89a7427ffa432428f4e26a8c9b283942e8066bb8",
        "24b3e4c9c943b7c348d15699bd1b51715f066f64670aae4f148c41c302c89c9a",
    ),
    *CLI_RULE_POLICY_MANIFEST_LOCKS[2:],
)
