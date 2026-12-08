#define _GNU_SOURCE
#include <node_api.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <stdlib.h>

/* The pinned Node 26.7.0 exports this V8/Abseil initializer. Calling it before
 * the fixture marker completes its one-time sysfs CPU-frequency read. */
extern double node_nominal_cpu_frequency(void) __asm__("_ZN4absl13base_internal19NominalCPUFrequencyEv");

static napi_value initialize_cpu(napi_env env, napi_callback_info info) {
    (void)info;
    double frequency = node_nominal_cpu_frequency();
    napi_value result;
    if (frequency <= 0 || napi_create_double(env, frequency, &result) != napi_ok) {
        napi_throw_error(env, NULL, "cannot initialize CPU frequency");
        return NULL;
    }
    return result;
}

static napi_value bytes(napi_env env, int fd, int mapped) {
    struct stat st;
    if (fd < 0 || fstat(fd, &st) || st.st_size <= 0) {
        napi_throw_error(env, NULL, "cannot inspect fixture input");
        return NULL;
    }
    size_t size = (size_t)st.st_size;
    void *data = mapped ? mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0) : malloc(size);
    if (data == MAP_FAILED || data == NULL || (!mapped && read(fd, data, size) != (ssize_t)size)) {
        napi_throw_error(env, NULL, "cannot read fixture input");
        return NULL;
    }
    napi_value result;
    napi_status status = napi_create_buffer_copy(env, size, data, NULL, &result);
    if (mapped) munmap(data, size); else free(data);
    if (status != napi_ok) {
        napi_throw_error(env, NULL, "cannot create result");
        return NULL;
    }
    return result;
}

static napi_value map_fd(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value arg;
    int32_t fd;
    if (napi_get_cb_info(env, info, &argc, &arg, NULL, NULL) != napi_ok || argc != 1 ||
        napi_get_value_int32(env, arg, &fd) != napi_ok) {
        napi_throw_error(env, NULL, "expected descriptor");
        return NULL;
    }
    return bytes(env, fd, 1);
}

static napi_value path_read(napi_env env, napi_callback_info info, int mapped) {
    size_t argc = 1, length = 0;
    napi_value arg;
    char path[4096];
    if (napi_get_cb_info(env, info, &argc, &arg, NULL, NULL) != napi_ok || argc != 1 ||
        napi_get_value_string_utf8(env, arg, path, sizeof(path), &length) != napi_ok ||
        length == 0 || length == sizeof(path) - 1) {
        napi_throw_error(env, NULL, "expected path");
        return NULL;
    }
    int fd = open(path, O_RDONLY);
    napi_value result = bytes(env, fd, mapped);
    if (fd >= 0) close(fd);
    return result;
}

static napi_value read_path(napi_env env, napi_callback_info info) {
    return path_read(env, info, 0);
}
static napi_value map_path(napi_env env, napi_callback_info info) {
    return path_read(env, info, 1);
}
static napi_value list_path(napi_env env, napi_callback_info info) {
    size_t argc = 1, length = 0;
    napi_value arg, result;
    char path[4096], buffer[4096];
    if (napi_get_cb_info(env, info, &argc, &arg, NULL, NULL) != napi_ok || argc != 1 ||
        napi_get_value_string_utf8(env, arg, path, sizeof(path), &length) != napi_ok ||
        length == 0 || length == sizeof(path) - 1) {
        napi_throw_error(env, NULL, "expected directory path");
        return NULL;
    }
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        napi_throw_error(env, NULL, "cannot open directory");
        return NULL;
    }
    long count;
    do {
        count = syscall(SYS_getdents64, fd, buffer, sizeof(buffer));
    } while (count > 0);
    int closed = close(fd);
    if (count != 0 || closed != 0 || napi_get_undefined(env, &result) != napi_ok) {
        napi_throw_error(env, NULL, "cannot list directory");
        return NULL;
    }
    return result;
}

static napi_value init(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        {"initializeCpu", NULL, initialize_cpu, NULL, NULL, NULL, napi_default, NULL},
        {"mapFd", NULL, map_fd, NULL, NULL, NULL, napi_default, NULL},
        {"readPath", NULL, read_path, NULL, NULL, NULL, napi_default, NULL},
        {"mapPath", NULL, map_path, NULL, NULL, NULL, napi_default, NULL},
        {"listPath", NULL, list_path, NULL, NULL, NULL, napi_default, NULL},
    };
    if (napi_define_properties(env, exports, 5, props) != napi_ok) return NULL;
    return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
