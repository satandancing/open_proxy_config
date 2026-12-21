from open_proxy_config.validation.mihomo_runner import probe_with_retry


def test_probe_retries_once_after_failure() -> None:
    calls = {"n": 0}

    def probe() -> int | None:
        calls["n"] += 1
        if calls["n"] == 1:
            return None
        return 42

    assert probe_with_retry(probe) == 42
    assert calls["n"] == 2
