#!/usr/bin/env python3
"""Compile and exercise actual consensus admission and publication guards."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PolicyTests(unittest.TestCase):
    def test_full_ring_and_diagnostic_limit(self):
        source = (ROOT / 'components/minitor/src/consensus.c').read_text()
        flags = source[source.index('static bool b_consensus_flag('):source.index('static void v_parse_pr_tag(')]
        admission = source[source.index('              ++seen_hsdir;'):source.index('              tmp_relay = malloc(')]
        api = (ROOT / 'components/minitor/src/minitor.c').read_text()
        guard_start = api.index('#if MINITOR_HSDIR_FETCH_LIMIT > 0', api.index('int d_setup_onion_service('))
        guard = api[guard_start:api.index('#endif', guard_start)+len('#endif')]
        code = '''#include <assert.h>
#include <string.h>
#include <stdbool.h>
#include "minitor_fetch_config.h"
#define MINITOR_LOG(...) ((void)0)
typedef struct {bool can_exit,can_guard,hsdir,suitable;} OnionRelay;
''' + flags + '\nstatic int publish(void) {\n' + guard + '\nreturn 0;\n}\n' + '''
int main(void) {
  OnionRelay parse_relay; int seen_hsdir=0,found_hsdir=0,line_length=0;
  for(int i=0;i<5000;++i) {
    memset(&parse_relay,0,sizeof(parse_relay));
    v_parse_s_tag(&parse_relay,"s Fast Stable Running Valid HSDir Guard");
    assert(parse_relay.hsdir && parse_relay.suitable);
''' + admission + '''
  }
  (void)line_length;
  assert(seen_hsdir==5000);
  assert(found_hsdir==(MINITOR_HSDIR_FETCH_LIMIT ? MINITOR_HSDIR_FETCH_LIMIT : 5000));
  assert(publish()==(MINITOR_HSDIR_FETCH_LIMIT ? -1 : 0));
  v_parse_s_tag(&parse_relay,"s Fastish Stable Running Valid HSDirectory");
  assert(!parse_relay.suitable && !parse_relay.hsdir);
  v_parse_s_tag(&parse_relay,"s Fast Stable Running HSDir");
  assert(!parse_relay.suitable && parse_relay.hsdir);
  v_parse_s_tag(&parse_relay,"s HSDir Valid Running");
  assert(parse_relay.hsdir); /* Full-ring admission must not require Fast/Stable. */
  return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            cfile = Path(directory) / 'policy.c'
            binary = Path(directory) / 'policy'
            cfile.write_text(code)
            for limit in (0, 30, 50, 100):
                with self.subTest(limit=limit):
                    subprocess.run(['gcc', '-std=c99', '-Wall', '-Wextra', '-Werror',
                                    '-I'+str(ROOT/'main'), '-DMINITOR_HSDIR_FETCH_LIMIT='+str(limit),
                                    str(cfile), '-o', str(binary)], check=True)
                    subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
