/* Safe reference utility: metadata only, no execution and no shell calls. */
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <openssl/sha.h>

int main(void) {
    char input[4096];
    if (!fgets(input, sizeof(input), stdin)) return 2;
    char path[2048] = {0};
    if (sscanf(input, "{\"path\":\"%2047[^\"]\"}", path) != 1) {
        puts("{\"error\":\"invalid_input\"}");
        return 1;
    }
    struct stat info;
    if (stat(path, &info) != 0 || !S_ISREG(info.st_mode)) {
        puts("{\"error\":\"path_is_not_an_authorized_regular_file\"}");
        return 1;
    }
    FILE *file = fopen(path, "rb");
    if (!file) { puts("{\"error\":\"file_open_failed\"}"); return 1; }
    SHA256_CTX context;
    SHA256_Init(&context);
    unsigned char buffer[8192];
    size_t read_count;
    while ((read_count = fread(buffer, 1, sizeof(buffer), file)) > 0) SHA256_Update(&context, buffer, read_count);
    fclose(file);
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256_Final(digest, &context);
    printf("{\"ok\":true,\"size\":%lld,\"sha256\":\"", (long long)info.st_size);
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) printf("%02x", digest[i]);
    puts("\"}");
    return 0;
}
