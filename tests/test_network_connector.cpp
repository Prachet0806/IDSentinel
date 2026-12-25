#include <catch2/catch_test_macros.hpp>
#include <connectors/NetworkConnector.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

// Process-scoped curl state for the test binary (mirrors main.cpp).
namespace {
CurlGlobal g_curlGlobal;

// Loopback HTTPS server with a throwaway certificate. Answers each connection
// with the next scripted response and counts how many were served.
class HttpsServer {
public:
    explicit HttpsServer(std::vector<std::string> responses)
        : responses_(std::move(responses)), ctx_(SSL_CTX_new(TLS_server_method()), SSL_CTX_free),
          listener_(BIO_new_accept("127.0.0.1:0"), BIO_free_all) {
#ifndef _WIN32
        std::signal(SIGPIPE, SIG_IGN); // the client may hang up mid-response
#endif
        const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_RSA_gen(2048), EVP_PKEY_free);
        const std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
        X509_set_version(cert.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600);
        X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
        X509_set_pubkey(cert.get(), key.get());
        auto* name = X509_get_subject_name(cert.get());
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
        X509_set_issuer_name(cert.get(), name);
        X509_sign(cert.get(), key.get(), EVP_sha256());
        SSL_CTX_use_certificate(ctx_.get(), cert.get());
        SSL_CTX_use_PrivateKey(ctx_.get(), key.get());
        BIO_set_nbio_accept(listener_.get(), 1); // so the thread can notice stop_
        if (BIO_do_accept(listener_.get()) <= 0) throw std::runtime_error("test server could not listen");
        port_ = BIO_get_accept_port(listener_.get());
        thread_ = std::thread([this] { serve(); });
    }
    ~HttpsServer() {
        stop_ = true;
        thread_.join();
    }
    HttpsServer(const HttpsServer&) = delete;
    HttpsServer& operator=(const HttpsServer&) = delete;

    std::string url() const { return "https://127.0.0.1:" + port_ + "/feed.csv"; }
    int served() const { return served_; }

private:
    void serve() {
        while (!stop_) {
            if (BIO_do_accept(listener_.get()) <= 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
                continue;
            }
            BIO* client = BIO_push(BIO_new_ssl(ctx_.get(), 0), BIO_pop(listener_.get()));
            std::string request;
            char buffer[1024];
            int got = 0;
            while (request.find("\r\n\r\n") == std::string::npos &&
                   (got = BIO_read(client, buffer, sizeof(buffer))) > 0) {
                request.append(buffer, static_cast<size_t>(got));
            }
            if (!request.empty()) {
                const auto index = static_cast<size_t>(served_++);
                const std::string& response = responses_[index < responses_.size() ? index : responses_.size() - 1];
                BIO_write(client, response.data(), static_cast<int>(response.size()));
                BIO_ssl_shutdown(client);
            }
            BIO_free_all(client);
        }
    }

    std::vector<std::string> responses_;
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx_;
    std::unique_ptr<BIO, decltype(&BIO_free_all)> listener_;
    std::string port_;
    std::atomic<bool> stop_ = false;
    std::atomic<int> served_ = 0;
    std::thread thread_;
};

std::string httpResponse(const std::string& status, const std::string& body) {
    return "HTTP/1.1 " + status + "\r\nContent-Length: " + std::to_string(body.size()) +
           "\r\nConnection: close\r\n\r\n" + body;
}

void setDevDisableTls(bool disabled) {
#ifdef _WIN32
    _putenv_s("IDSENTINEL_DEV_DISABLE_TLS", disabled ? "1" : "");
#else
    if (disabled) setenv("IDSENTINEL_DEV_DISABLE_TLS", "1", 1);
    else unsetenv("IDSENTINEL_DEV_DISABLE_TLS");
#endif
}

// Accepts the throwaway certificate for one test.
struct TrustTestCertificate {
    TrustTestCertificate() { setDevDisableTls(true); }
    ~TrustTestCertificate() { setDevDisableTls(false); }
};
}

TEST_CASE("NetworkConnector - rejects plain HTTP", "[network]") {
    NetworkConnector net;
    auto result = net.fetch("http://example.com/hr_feed.csv");
    REQUIRE(result.hasError());
    REQUIRE(result.error().code == "URL_SCHEME");
}

TEST_CASE("NetworkConnector - rejects non-HTTP schemes", "[network]") {
    NetworkConnector net;
    REQUIRE(net.fetch("ftp://example.com/hr_feed.csv").error().code == "URL_SCHEME");
    REQUIRE(net.fetch("file:///etc/passwd").error().code == "URL_SCHEME");
    REQUIRE(net.fetch("not-a-url").error().code == "URL_SCHEME");
    REQUIRE(net.fetch("").error().code == "URL_SCHEME");
}

TEST_CASE("NetworkConnector - HTTPS passes scheme validation", "[network]") {
    NetworkConnector net;
    net.setTimeouts(2, 5);
    net.setMaxRetries(0);
    // .invalid never resolves (RFC 2606): fails fast on DNS, proving the
    // URL cleared scheme validation and reached the transport layer.
    auto result = net.fetch("https://nonexistent.invalid/hr_feed.csv");
    REQUIRE(result.hasError());
    REQUIRE(result.error().code != "URL_SCHEME");
}

TEST_CASE("redactUrlForLogging - strips credentials, query, fragment", "[network]") {
    REQUIRE(redactUrlForLogging("https://user:s3cret@hr.example.com/feed?token=abc#frag")
            == "https://[credentials]@hr.example.com/feed");
    REQUIRE(redactUrlForLogging("https://hr.example.com/feed?token=abc")
            == "https://hr.example.com/feed");
    REQUIRE(redactUrlForLogging("https://hr.example.com/feed")
            == "https://hr.example.com/feed");
    REQUIRE(redactUrlForLogging("https://hr.example.com:8443/feed")
            == "https://hr.example.com:8443/feed");
    REQUIRE(redactUrlForLogging("not-a-url") == "[redacted-url]");
    REQUIRE(redactUrlForLogging("") == "[redacted-url]");
}

TEST_CASE("NetworkConnector - uppercase HTTPS scheme accepted", "[network]") {
    NetworkConnector net;
    net.setTimeouts(2, 5);
    net.setMaxRetries(0);
    auto result = net.fetch("HTTPS://nonexistent.invalid/hr_feed.csv");
    REQUIRE(result.hasError());
    REQUIRE(result.error().code != "URL_SCHEME");
}

TEST_CASE("NetworkConnector rejects an untrusted certificate", "[network]") {
    HttpsServer server({httpResponse("200 OK", "id,name,department\n")});
    NetworkConnector net;
    net.setMaxRetries(0);
    REQUIRE(net.fetch(server.url()).hasError());
    REQUIRE(server.served() == 0);
}

TEST_CASE("NetworkConnector enforces the response size limit", "[network]") {
    const TrustTestCertificate trust;
    HttpsServer server({httpResponse("200 OK", "12345678"), httpResponse("200 OK", "123456789")});
    NetworkConnector net;
    net.setMaxResponseBytes(8);
    auto exact = net.fetch(server.url());
    REQUIRE(exact.hasValue());
    REQUIRE(exact.value() == "12345678");
    auto over = net.fetch(server.url());
    REQUIRE(over.hasError());
    REQUIRE(over.error().code == "RESPONSE_TOO_LARGE");
    REQUIRE(server.served() == 2); // not retried
}

TEST_CASE("NetworkConnector retries temporary failures only", "[network]") {
    const TrustTestCertificate trust;
    NetworkConnector net;
    net.setMaxRetries(1);
    {
        HttpsServer server({httpResponse("503 Service Unavailable", "busy"), httpResponse("200 OK", "feed")});
        auto result = net.fetch(server.url());
        REQUIRE(result.hasValue());
        REQUIRE(result.value() == "feed"); // nothing left over from the failed attempt
        REQUIRE(server.served() == 2);
    }
    {
        HttpsServer server({httpResponse("404 Not Found", "")});
        auto result = net.fetch(server.url());
        REQUIRE(result.hasError());
        REQUIRE(result.error().code == "HTTP_ERROR");
        REQUIRE(server.served() == 1);
    }
}
