#include <node_api.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>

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
static napi_value init(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        {"mapFd", NULL, map_fd, NULL, NULL, NULL, napi_default, NULL},
        {"readPath", NULL, read_path, NULL, NULL, NULL, napi_default, NULL},
        {"mapPath", NULL, map_path, NULL, NULL, NULL, napi_default, NULL},
    };
    if (napi_define_properties(env, exports, 3, props) != napi_ok) return NULL;
    return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
