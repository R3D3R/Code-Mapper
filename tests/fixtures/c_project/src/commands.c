#include "../include/app.h"
#include <stdlib.h>
#include <stdio.h>

void run_command(const char *command) { system(command); }
const char *identity(const char *value) { return value; }
static void helper(const char *value) { puts(value); }
void first_private(const char *value) { helper(value); }
