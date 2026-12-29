#include "rudra_verify_api.hpp"

namespace rudra::verify_api {

const char* rudra_verify_library_version() noexcept {
    return kEngineVersion;
}

} // namespace rudra::verify_api
