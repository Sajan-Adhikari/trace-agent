# Helper test cases

Helper and one-off tests kept in the repository but out of the permanent suite and out of
`docs/test-catalog.md`. Nothing here is run by `pytest` or `cargo test`. Tests already removed are
in git history, not here.

| Name | Location | What it is for | Keep? |
|---|---|---|---|
| ECC608 identity dump | `firmware/uno-r4/hardware_bring_up/ecc608_identity/`, decoded by `hardware_bring_up/scripts/decode_ecc608.py` | Config zone, lock state, public keys and SelfTest of all three chips, with the raw status bytes. | Yes: the way to see why a chip fails now that `trace_signer` reports only `chip_failed_<op>`. |
| ArduinoECCX08 library test | `firmware/uno-r4/hardware_bring_up/eccx08_library_test/` | Read-only check that ArduinoECCX08 1.4.1 works on 0x36 (serial, lock state, random, slot 2 key, 5 signatures). Run 2026-11-04, passed (`hardware_bring_up/evidence/2026-11-04/eccx08_library_test_output.txt`). | Yes, while `sbom/firmware.md` and `firmware/protocol/README.md` cite that evidence. |
