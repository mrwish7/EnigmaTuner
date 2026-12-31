# Turn a text file into a C++ header holding it as a raw string literal: cmake -DIN=.. -DOUT=.. -P embed.cmake
file(READ ${IN} content)
string(LENGTH "${content}" len)
# Long raw literals are fine for GCC; split anyway to stay friendly to other compilers
set(out "// generated from ${IN}\n#pragma once\nstatic const char* const kE2TunePy =\n")
set(pos 0)
while(pos LESS len)
  string(SUBSTRING "${content}" ${pos} 8000 chunk)
  string(APPEND out "R\"E2TUNE(${chunk})E2TUNE\"\n")
  math(EXPR pos "${pos} + 8000")
endwhile()
string(APPEND out ";\n")
file(WRITE ${OUT} "${out}")
