#!/usr/bin/env python3
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CacheTests(unittest.TestCase):
    def test_blank_lines_and_truncated_cache(self):
        source = (ROOT / 'components/minitor/src/consensus.c').read_text()
        functions = source[source.index('static int d_parse_date_string('):
                           source.index('static int d_parse_line_to_consensus(')]
        code = '''#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/stat.h>
#define MINITOR_TIMEGM timegm
#define MINITOR_LOG(...) ((void)0)
typedef struct {int method;time_t valid_after,fresh_until,valid_until;
uint8_t shared_rand[32],previous_shared_rand[32];} NetworkConsensus;
static int d_base_64_decode(uint8_t* out,char* in,int n)
{(void)in;(void)n;memset(out,0,32);return 32;}
''' + functions + '''
int main(void) {
 const char* fixtures[]={"", "\\n", "consensus-method 30\\n", "\\nconsensus-method 30\\ndir-source test\\n"};
 for(int i=0;i<4;++i) {
   FILE* f=tmpfile();assert(f);fputs(fixtures[i],f);rewind(f);
   NetworkConsensus c={0};int r=d_parse_network_consensus_from_file(fileno(f),&c);
   assert(r==(i==3?0:-1));if(i==3) assert(c.method==30);fclose(f);
 }
 FILE* f=tmpfile();assert(f);for(int i=0;i<200;++i)fputc('x',f);rewind(f);
 char line[200];assert(d_parse_line(fileno(f),line,sizeof(line))==199);fclose(f);
 return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            cfile = Path(directory) / 'cache.c'
            binary = Path(directory) / 'cache'
            cfile.write_text(code)
            subprocess.run(['gcc', '-std=c99', '-Wall', '-Wextra', '-Werror',
                            '-Wno-sign-compare', str(cfile), '-o', str(binary)], check=True)
            subprocess.run([str(binary)], timeout=3, check=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
