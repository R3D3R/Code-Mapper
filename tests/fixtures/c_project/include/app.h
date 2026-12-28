#ifndef CODEMAP_C_APP_H
#define CODEMAP_C_APP_H

#define CALL_COMMAND(value) run_command(value)
typedef void (*command_handler)(const char *);

void run_command(const char *command);
const char *identity(const char *value);
void first_private(const char *value);
void second_private(const char *value);
void CaseSink(const char *value);
void casesink(const char *value);

static inline int header_value(void) { return 7; }
#endif
