# #142 closeout, 2026-12-25

State of [#142](https://github.com/b-git-hub/network-analyser/issues/142) on 2026-12-25.
Claims about code are true at `ticket-142-hardening-cleanup@52bccb9` (PR #201 into `main`,
opened from `main@40627b2`), unless a date says otherwise.

## Where #142 stood on 2026-11-23

On 2026-11-23, [the closeout page](review-fixes-closeout-2026-11-23.md#142-code-complete-lab-checks-outstanding)
recorded #142 code-complete: every ticket item had landed at `eb134b8` on 2026-11-22, and the
audit against `main@6a9d4f7` found no missing code or doc item. Two cosmetic items remained,
and lab checks K5, K7, L1 and L7 were still outstanding.

## Cosmetic items closed on 2026-12-25

Commit `52bccb9` on `ticket-142-hardening-cleanup` (PR
[#201](https://github.com/b-git-hub/network-analyser/pull/201), into `main`, base
`main@40627b2`) closed both cosmetic items with no behaviour change:

- **Dead constant removed.** `network_analyser/platforms/collection.py` no longer defines
  `DEVICE_ROLE_OUT_OF_DATE`; its two `__all__` re-exports and imports in
  `platforms/ios_xe/outdated.py` and `platforms/nxos/outdated.py` are gone. The live wording
  is `analysis/role.py`'s `_ROLE_CAUSES`. Nothing in the repo read the constant.
- **Doc qualifier added.** [docs/config-facts.md](../config-facts.md)'s
  `hardening-snmp-v3-priv` row now repeats the `show snmp user` qualifier already used for
  `snmp_v3_user_crypto`: IOS/IOS-XE read their users from `show snmp user`, NX-OS from the
  config facts.

## Gate on 2026-12-25

`uv run --locked python scripts/check.py` on `52bccb9`: ruff format, ruff lint and both mypy
runs pass; pytest **3227 passed, 21 failed, 1 skipped**. The 21 failures are the known Windows
baseline in the [2026-11-23 baseline page](windows-check-baseline-2026-11-23.md), none new.
No test was added: no code reads the removed constant, and no test parses the doc.

## Why #142 is still open on 2026-12-25

Lab checks K5, K7, L1 and L7 ([lab checklist](../lab-checklist.md)) have not been run. On
2026-12-25 this session found no VPN/CML lab interface on the operator PC; the checks need a
booked CML sandbox. #142 therefore stays open until the operator records those results.

## Links

- [Closeout, 2026-11-23](review-fixes-closeout-2026-11-23.md) (superseded for the two
  cosmetic items by this page; lab checks still outstanding there)
- [Lab checklist](../lab-checklist.md) (K5, K7, L1, L7)
- [#142](https://github.com/b-git-hub/network-analyser/issues/142)
- [PR #201](https://github.com/b-git-hub/network-analyser/pull/201)
- [Config facts](../config-facts.md)
- [Windows check baseline, 2026-11-23](windows-check-baseline-2026-11-23.md)
