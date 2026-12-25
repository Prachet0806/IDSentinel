#pragma once
#include <variant>
#include <string>
#include <utility>

struct Error {
    std::string code;
    std::string message;
};

template<typename T, typename E = Error>
class Result {
    std::variant<T, E> storage_;

    Result(T&& value) : storage_(std::move(value)) {}
    Result(const T& value) : storage_(value) {}
    Result(E&& error) : storage_(std::move(error)) {}
    Result(const E& error) : storage_(error) {}

public:
    static Result ok(T value) { return Result(std::move(value)); }
    static Result err(E error) { return Result(std::move(error)); }

    [[nodiscard]] bool hasValue() const noexcept { return std::holds_alternative<T>(storage_); }
    [[nodiscard]] bool hasError() const noexcept { return std::holds_alternative<E>(storage_); }

    [[nodiscard]] T& value() & {
        if (!hasValue()) throw std::bad_variant_access();
        return std::get<T>(storage_);
    }
    [[nodiscard]] const T& value() const& {
        if (!hasValue()) throw std::bad_variant_access();
        return std::get<T>(storage_);
    }
    [[nodiscard]] T&& value() && {
        if (!hasValue()) throw std::bad_variant_access();
        return std::get<T>(std::move(storage_));
    }

    [[nodiscard]] E& error() & {
        if (!hasError()) throw std::bad_variant_access();
        return std::get<E>(storage_);
    }
    [[nodiscard]] const E& error() const& {
        if (!hasError()) throw std::bad_variant_access();
        return std::get<E>(storage_);
    }

    [[nodiscard]] T& operator*() & { return value(); }
    [[nodiscard]] const T& operator*() const& { return value(); }
    [[nodiscard]] T&& operator*() && { return std::move(value()); }
};

template<typename E>
class Result<void, E> {
    std::variant<std::monostate, E> storage_;

    Result() : storage_(std::monostate{}) {}
    Result(E&& error) : storage_(std::move(error)) {}
    Result(const E& error) : storage_(error) {}

public:
    static Result ok() { return Result(); }
    static Result err(E error) { return Result(std::move(error)); }

    [[nodiscard]] bool hasValue() const noexcept { return std::holds_alternative<std::monostate>(storage_); }
    [[nodiscard]] bool hasError() const noexcept { return std::holds_alternative<E>(storage_); }

    void value() const {
        if (!hasValue()) throw std::bad_variant_access();
    }

    [[nodiscard]] E& error() & {
        if (!hasError()) throw std::bad_variant_access();
        return std::get<E>(storage_);
    }
    [[nodiscard]] const E& error() const& {
        if (!hasError()) throw std::bad_variant_access();
        return std::get<E>(storage_);
    }
};
