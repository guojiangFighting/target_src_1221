# -*- coding: utf-8 -*-
"""本地验证 RateGate：距上次间隔不足时必须睡满。"""
from __future__ import annotations

import tempfile
import time
from pathlib import Path

from step12_collect import ChuanyuShieldError, RateGate, looks_like_waf


def main() -> None:
    assert looks_like_waf("请求验证码时失败：当前访问已被创宇盾拦截")
    assert looks_like_waf("打码失败: 获取token失败: invalid character '<'")
    assert not looks_like_waf("操作成功")

    with tempfile.TemporaryDirectory() as td:
        state = Path(td) / "state.json"
        gate = RateGate(state, min_interval_sec=1.5, waf_cooldown_sec=2.0)
        gate.mark_request()
        t0 = time.time()
        gate.wait_before_request()
        waited = time.time() - t0
        assert waited >= 1.2, waited
        print("min_interval ok", round(waited, 2))

        gate.mark_block("当前访问已被创宇盾拦截")
        t1 = time.time()
        gate.wait_before_request()
        waited2 = time.time() - t1
        assert waited2 >= 1.5, waited2
        print("waf_cooldown ok", round(waited2, 2))

        try:
            raise ChuanyuShieldError("创宇盾")
        except ChuanyuShieldError:
            pass
        print("all rate-gate checks passed")


if __name__ == "__main__":
    main()
