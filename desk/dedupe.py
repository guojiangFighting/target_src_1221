#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""兼容入口：去重实现已收到 common.assets。"""
from common.assets import (  # noqa: F401
    dedupe_hosts,
    dedupe_urls,
    file_sha256,
    inputs_hash,
    merge_host_files,
    normalize_host,
    normalize_url,
    read_lines,
    write_lines,
)
