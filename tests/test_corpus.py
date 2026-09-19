"""End-to-end tests: every hidden string is absent statically and recovered by the right pass."""

import pytest

import samples

OPTS = samples.OPT_LEVELS


def values(report, *kinds):
    return {s.value for s in report.strings if s.kind in kinds}


def assert_hidden(report, secret):
    assert secret not in values(report, "static"), "secret leaked into static strings; sample is broken"


@pytest.mark.parametrize("opt", OPTS)
@pytest.mark.parametrize("secret", list(samples.ROLLING_SECRETS.values()))
def test_rolling_decoder(reports, opt, secret):
    r = reports(f"rolling{opt}")
    assert_hidden(r, secret)
    assert secret in values(r, "decoded")


@pytest.mark.parametrize("opt", OPTS)
def test_decoder_identified_by_name(reports, opt):
    r = reports(f"rolling{opt}")
    assert r.decoders and r.decoders[0].label == "decode"


@pytest.mark.parametrize("opt", OPTS)
def test_decoded_strings_attributed_to_callsites(reports, opt):
    r = reports(f"rolling{opt}")
    hits = [s for s in r.strings if s.kind == "decoded"]
    assert len({h.callsite for h in hits}) == len(hits)
    assert all(h.function == r.decoders[0].va for h in hits)


@pytest.mark.parametrize("opt", OPTS)
@pytest.mark.parametrize("secret", list(samples.STACK_SECRETS.values()))
def test_stack_strings(reports, opt, secret):
    r = reports(f"stack{opt}")
    assert_hidden(r, secret)
    assert secret in values(r, "stack")


@pytest.mark.parametrize("opt", OPTS)
def test_tight_string(reports, opt):
    r = reports(f"stack{opt}")
    assert_hidden(r, samples.TIGHT_SECRET)
    assert samples.TIGHT_SECRET in values(r, "tight")


@pytest.mark.parametrize("opt", OPTS)
def test_xor_bruteforce(reports, opt):
    r = reports(f"xordata{opt}")
    assert_hidden(r, samples.XOR_SECRET)
    hit = next(s for s in r.strings if s.value == samples.XOR_SECRET)
    assert hit.kind == "xor" and hit.xor_key == samples.XOR_KEY
    assert "url" in hit.tags and "ipv4" in hit.tags


@pytest.mark.parametrize("opt", OPTS)
def test_pe_decoders(reports, opt):
    r = reports(f"pe{opt}")
    assert r.fmt == "pe" and r.bits == 64
    decoded = {s.value: s for s in r.strings if s.kind == "decoded"}
    assert samples.PE_SECRET in decoded
    assert samples.WIDE_SECRET in decoded
    assert decoded[samples.WIDE_SECRET].encoding == "utf-16le"


@pytest.mark.parametrize("opt", OPTS)
def test_plain_binary_has_no_false_positives(reports, opt):
    r = reports(f"plain{opt}")
    assert not values(r, "stack", "tight", "decoded", "xor")
    for s in samples.PLAIN_STRINGS:
        assert s in values(r, "static")


@pytest.mark.parametrize("name", ["rolling-O0", "stack-O0", "xordata-O0", "pe-O0"])
def test_hidden_strings_outrank_static_noise(reports, name):
    r = reports(name)
    hidden = [s for s in r.strings if s.kind != "static"]
    static = [s for s in r.strings if s.kind == "static"]
    assert hidden and min(h.score for h in hidden) > max(s.score for s in static[:5])
