#!/usr/bin/env python3
# Copyright (C) 2026 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import os
import re
import sys
import tempfile
import unittest

BLOCKLIST_TYPES = [
    'int',
    'long',
    'signed',
    'short',
    'unsigned',
]

# Statically define any extra header files or directories to check in addition
# to the default include/ directory.
EXTRA_HEADERS_TO_CHECK = ['locks/include/locks/bpf_lock_contention.h']


def strip_comments(text):
  text = re.sub(r'//.*', '', text)
  text = re.sub(r'/\*.*?\*/', '', text, flags=re.DOTALL)
  return text


def check_header(filepath):
  with open(filepath, 'r') as f:
    content = f.read()

  errors = []
  content = strip_comments(content)
  struct_matches = re.finditer(
      r'\bstruct\s*(\w+)?\s*\{(.*?)\}', content, re.DOTALL
  )

  for match in struct_matches:
    struct_name = match.group(1) or 'anonymous'
    struct_body = match.group(2)

    statements = struct_body.split(';')
    for statement in statements:
      statement = statement.strip()
      if not statement:
        continue

      normalized = re.sub(r'\s+', ' ', statement)

      # Check for pointers
      if '*' in normalized:
        errors.append(
            f"Struct '{struct_name}': Pointer found in member '{statement}'"
        )

      # Check for non-portable keywords
      for keyword in BLOCKLIST_TYPES:
        if re.search(r'\b' + keyword + r'\b', normalized):
          errors.append(
              f"Struct '{struct_name}': Use of '{keyword}' in '{statement}'."
              ' Use explicit width types (e.g., int32_t, uint32_t, int64_t,'
              ' uint64_t)'
          )
          break

  return errors


class TestBpfPortability(unittest.TestCase):

  def test_clean_struct(self):
    content = """
        struct clean_struct {
            uint32_t a;
            uint64_t b;
            char name[16];
        };
        """
    self.assert_no_errors(content)

  def test_pointer(self):
    content = """
        struct bad_struct {
            void* ptr;
        };
        """
    self.assert_has_error(content, 'Pointer found')

  def test_long(self):
    content = """
        struct bad_struct {
            unsigned long val;
        };
        """
    self.assert_has_error(content, "Use of 'long'")

  def test_int(self):
    content = """
        struct bad_struct {
            int val;
        };
        """
    self.assert_has_error(content, "Use of 'int'")

  def test_unsigned(self):
    content = """
        struct bad_struct {
            unsigned val;
        };
        """
    self.assert_has_error(content, "Use of 'unsigned'")

  def test_short(self):
    content = """
        struct bad_struct {
            short val;
        };
        """
    self.assert_has_error(content, "Use of 'short'")

  def test_signed(self):
    content = """
        struct bad_struct {
            signed val;
        };
        """
    self.assert_has_error(content, "Use of 'signed'")

  # Helper methods
  def assert_no_errors(self, content):
    with tempfile.NamedTemporaryFile(mode='w', suffix='.h', delete=False) as f:
      f.write(content)
      filepath = f.name
    try:
      errors = check_header(filepath)
      self.assertEqual(errors, [])
    finally:
      os.remove(filepath)

  def assert_has_error(self, content, expected_error_part):
    with tempfile.NamedTemporaryFile(mode='w', suffix='.h', delete=False) as f:
      f.write(content)
      filepath = f.name
    try:
      errors = check_header(filepath)
      self.assertTrue(
          any(expected_error_part in err for err in errors),
          f"Expected error containing '{expected_error_part}', got: {errors}",
      )
    finally:
      os.remove(filepath)

  def test_project_headers(self):
    # This tests first attempts to find the default project headers directory. This is dynamic, and
    # is dependent on whether test is run locally or in presubmit. Next, it finds all header files
    # in that path, followed by adding the explicitly defined extra headers in
    # EXTRA_HEADERS_TO_CHECK. Then it scans and parses each unique file in the list for portability.

    exec_dir = os.path.abspath(os.path.dirname(sys.argv[0]))
    possible_paths = [
        os.path.join(exec_dir, 'include'),
        os.path.join(exec_dir, '..', 'include'),
        os.path.join(exec_dir, 'system', 'bpfprogs', 'include'),
    ]

    include_dir = None
    for path in possible_paths:
      if os.path.isdir(path):
        include_dir = path
        break

    if not include_dir:
      # Fallback to local workspace path if running manually from repo
      local_path = os.path.abspath(
          os.path.join(os.path.dirname(__file__), '..', 'include')
      )
      if os.path.isdir(local_path):
        include_dir = local_path

    files_to_check = []

    # Collect default headers
    if include_dir:
      for root, _, files in os.walk(include_dir):
        for file in files:
          if file.endswith('.h'):
            files_to_check.append(os.path.join(root, file))
    elif not EXTRA_HEADERS_TO_CHECK:
      self.fail(
          "Could not find 'include' directory containing headers to check."
          f' Searched: {possible_paths}'
      )

    # Collect extra headers
    for path in EXTRA_HEADERS_TO_CHECK:
      # Resolve relative to script location if it's a relative path and doesn't exist directly
      resolved_path = path
      if not os.path.isabs(path) and not os.path.exists(path):
        resolved_path = os.path.abspath(
            os.path.join(os.path.dirname(__file__), '..', path)
        )

      if os.path.exists(resolved_path):
        if os.path.isdir(resolved_path):
          for root, _, files in os.walk(resolved_path):
            for file in files:
              if file.endswith('.h'):
                files_to_check.append(os.path.join(root, file))
        else:
          files_to_check.append(resolved_path)
      else:
        self.fail(
            f'Statically defined extra header path not found: {path} (resolved'
            f' to {resolved_path})'
        )

    files_to_check = list(set(files_to_check))
    if not files_to_check:
      self.fail('No header files found to check.')

    has_errors = False
    all_errors = []
    for filepath in files_to_check:
      errors = check_header(filepath)
      if errors:
        all_errors.append((filepath, errors))
        has_errors = True

    if has_errors:
      err_msg = '\n'.join(f'{fp}: {errs}' for fp, errs in all_errors)
      self.fail(f'Portability errors found in project headers:\n{err_msg}')


if __name__ == '__main__':
  # Need verbosity for Gerrit to recognize that test has run
  unittest.main(verbosity=2)
