/* Verify that unloading a protected library retires its watchdog safely. */
#include <dlfcn.h>
#include <stddef.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2)
        return 64;
    for (int i = 0; i < 12; ++i) {
        void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            fprintf(stderr, "dlopen %d failed: %s\n", i, dlerror());
            return 1;
        }
        size_t (*fn)(const char *) =
            (size_t (*)(const char *))dlsym(h, "parallax_sample_strlen");
        if (!fn || fn("parallax") != 8) {
            fprintf(stderr, "dlsym/call %d failed\n", i);
            return 2;
        }
        if (dlclose(h) != 0) {
            fprintf(stderr, "dlclose %d failed\n", i);
            return 3;
        }
        usleep(10000);
    }
    puts("dlclose lifecycle smoke: PASS");
    return 0;
}
