#include "../include/app.h"
#include <stdlib.h>
#include <stdio.h>

static void helper(const char *value) { system(value); }
void second_private(const char *value) { helper(value); }
void CaseSink(const char *value) { system(value); }
void casesink(const char *value) { puts(value); }
