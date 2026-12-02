#!/bin/sh
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu
root="$(git rev-parse --show-toplevel)"
existing="$(git config --get core.hooksPath || true)"
if [ -n "${existing}" ] && [ "${existing}" != "${root}/.githooks" ]; then
  echo 'Repository hooks installation refused an existing hooksPath' >&2
  exit 1
fi
if [ -z "${existing}" ]; then
  hooks="$(git rev-parse --git-path hooks)"
  for name in pre-commit pre-push; do
    if [ -e "${hooks}/${name}" ]; then
      echo 'Repository hooks installation refused an existing hook' >&2
      exit 1
    fi
  done
fi
git config --local core.hooksPath "${root}/.githooks"
echo 'Repository privacy hooks installed'
