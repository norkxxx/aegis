#pragma once
#include "aegis/activation.hpp"
namespace aegis::enrollment {
std::string request(const std::filesystem::path& vault, std::string_view pin, std::string alias);
ActivationCertificate import(const std::filesystem::path& vault, std::string_view pin,
                             std::string_view cert_text, std::span<const Byte> trusted_root, bool git_managed=false);
void active(const RecordMap& records);
void issue(const std::filesystem::path& admin_vault, std::string_view passphrase,
           std::string_view request_text, const std::filesystem::path& output);
std::string poll_token(std::string_view raw);
std::string ticket(const std::filesystem::path&, std::string_view pin);
std::string submission(const std::filesystem::path&, std::string_view pin);
struct MailRequest { std::string poll_hash, ticket_hash, request; EnrollmentRequest device; };
MailRequest verify_submission(std::string_view text, bool require_recent = true);
void pin_root(const std::filesystem::path&, std::string_view pin, const Bytes& key);
void finish_delivery(const std::filesystem::path&, std::string_view pin);
}
