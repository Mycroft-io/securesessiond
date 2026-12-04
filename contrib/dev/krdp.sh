#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Mycroft Technologies Inc.

# kwin treats every argument as its own app, hence the extra hop
exec "$(dirname "$(readlink -f "$0")")/session.sh" krdp
