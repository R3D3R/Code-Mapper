#include "../include/app.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

void read_command(void) {
    char buffer[128];
    read(0, buffer, sizeof(buffer));
    run_command(buffer);
}

void receive_command(int socket_fd) {
    char buffer[128];
    recv(socket_fd, buffer, sizeof(buffer), 0);
    run_command(buffer);
}

void stream_command(void) {
    char buffer[128];
    fgets(buffer, sizeof(buffer), stdin);
    run_command(buffer);
}

void environment_command(void) { run_command(getenv("MAPPER_C_COMMAND")); }
void returned_command(void) { run_command(identity(getenv("MAPPER_C_RETURN"))); }
void copied_command(void) {
    char buffer[128];
    strcpy(buffer, getenv("MAPPER_C_COPY"));
    run_command(buffer);
}
void lower_case_only(void) { casesink(getenv("MAPPER_C_LOWER")); }
void upper_case_only(void) { CaseSink(getenv("MAPPER_C_UPPER")); }
void literal_control(void) { run_command("fixed command"); }
void unknown_callback(command_handler handler, const char *value) { handler(value); }

#if 0
void inactive_branch(void) { system(getenv("INACTIVE_COMMAND")); }
#endif

#ifdef ENABLE_EXTRA
void configured_branch(void) { system(getenv("EXTRA_COMMAND")); }
#endif

int main(int argc, char **argv) {
    command_handler callback = run_command;
    char copied[128];
    if (argc > 1) {
        CALL_COMMAND(argv[1]);
        callback(argv[1]);
        run_command(identity(argv[1]));
        strcpy(copied, argv[1]);
        run_command(copied);
        printf(argv[1]);
        first_private(argv[1]);
        second_private(argv[1]);
        CaseSink(argv[1]);
        casesink("fixed value");
    }
    return header_value();
}
