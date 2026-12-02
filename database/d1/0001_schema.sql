-- SubSeer schema for Cloudflare D1 (SQLite).
--
-- Generated from database/migrations/*.ts, which remain the source of truth for
-- Postgres and the tests: it is the schema those produce on SQLite. The
-- Postgres-only triggers are not included, as on the SQLite used by tests.
--
-- Apply with: deno task d1:migrate
-- Later schema changes go in new, numbered files here. Never edit an applied one.

CREATE TABLE `household_membership` (`user_id` integer not null, `household_id` integer not null, `role` varchar(50) not null default 'Member', `created_at` datetime not null default CURRENT_TIMESTAMP, `updated_at` datetime not null default CURRENT_TIMESTAMP, foreign key(`user_id`) references "user"(`user_id`) on delete CASCADE, foreign key(`household_id`) references `household`(`household_id`) on delete CASCADE, primary key (`user_id`, `household_id`));

CREATE TABLE "shared_account" (`item_id` integer not null primary key autoincrement, "household_id" integer not null, `service_name` varchar(255) not null, `service_username` varchar(255), `created_at` datetime not null default CURRENT_TIMESTAMP, `updated_at` datetime not null default CURRENT_TIMESTAMP, foreign key("household_id") references `household`(`household_id`) on delete CASCADE);

CREATE TABLE `user_vault_access` (`user_id` integer not null, `item_id` integer not null, `encrypted_service_password` blob not null, `created_at` datetime not null default CURRENT_TIMESTAMP, `updated_at` datetime not null default CURRENT_TIMESTAMP, foreign key(`user_id`) references "user"(`user_id`) on delete CASCADE, foreign key(`item_id`) references "shared_account"(`item_id`) on delete CASCADE, primary key (`user_id`, `item_id`));

CREATE TABLE `user_by_username` (`username` varchar(255) not null, `user_id` integer not null, foreign key(`user_id`) references `user`(`user_id`) on delete CASCADE, primary key (`username`));

CREATE TABLE "user" (`user_id` integer PRIMARY KEY AUTOINCREMENT NOT NULL, `public_key` blob NOT NULL, `password_salt` blob NOT NULL, `encrypted_private_key` blob NOT NULL, `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP, `updated_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP);

CREATE TABLE `user_by_email` (`email_address` varchar(320) not null, `user_id` integer not null, foreign key(`user_id`) references `user`(`user_id`) on delete CASCADE, primary key (`email_address`));

CREATE TABLE "household" (`household_id` integer PRIMARY KEY AUTOINCREMENT NOT NULL, `household_name` varchar(255) NOT NULL, `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP, `updated_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP);

CREATE TABLE `session_states` (`session_state_id` integer not null, `friendly_name` varchar(64) not null, `is_valid` boolean not null, primary key (`session_state_id`));

CREATE TABLE `session` (`session_id` integer not null primary key autoincrement, `session_state_id` integer not null, `ip_address` text not null, `expires_at` datetime not null, `user_agent` text not null, foreign key(`session_state_id`) references `session_states`(`session_state_id`));

CREATE TABLE `session_login_nonce` (`session_id` integer not null, `login_form_nonce` integer not null, `used` boolean not null default '0', foreign key(`session_id`) references `session`(`session_id`) on delete CASCADE, primary key (`login_form_nonce`));

CREATE TABLE `session_logged_in` (`session_id` integer not null, `user_id` integer not null, `session_token_hash` blob not null, `logged_in_at` datetime not null, foreign key(`session_id`) references `session`(`session_id`), foreign key(`user_id`) references `user`(`user_id`), primary key (`session_id`));

CREATE TABLE `password_access_log` (`accessed_id` integer not null primary key autoincrement, `session_id` integer not null, `item_id` integer not null, `accessed_at` datetime not null);

CREATE TABLE `email` (`email_id` integer not null primary key autoincrement, `message_content` text not null, `sender_user_id` integer null, `recipient_user_id` integer not null, `sent_at` datetime null, foreign key(`sender_user_id`) references `user`(`user_id`) on delete SET NULL, foreign key(`recipient_user_id`) references `user`(`user_id`) on delete CASCADE);

CREATE TABLE `household_join_request` (`join_request_id` integer not null primary key autoincrement, `user_id` integer not null, `household_id` integer not null, `expires_at` datetime not null, `email_id` integer not null, foreign key(`user_id`) references `user`(`user_id`) on delete CASCADE, foreign key(`household_id`) references `household`(`household_id`) on delete CASCADE, foreign key(`email_id`) references `email`(`email_id`) on delete CASCADE);

CREATE TABLE `email_verify_request` (`verify_request_id` integer not null primary key autoincrement, `user_id` integer not null, `email_address` varchar(320) not null, `expires_at` datetime not null, `email_id` integer not null, foreign key(`user_id`) references `user`(`user_id`) on delete CASCADE, foreign key(`email_id`) references `email`(`email_id`) on delete CASCADE);

CREATE TABLE `session_twostep_request` (`twostep_request_id` integer not null primary key autoincrement, `approval_code_hash` blob not null, `session_id` integer not null, `expires_at` datetime not null, `email_id` integer not null, foreign key(`session_id`) references `session`(`session_id`) on delete CASCADE, foreign key(`email_id`) references `email`(`email_id`) on delete CASCADE);

CREATE INDEX `idx_household_membership_household` on `household_membership` (`household_id`);

CREATE INDEX `idx_shared_vault_password_group` on "shared_account" ("household_id");

CREATE INDEX `idx_user_vault_access_item` on `user_vault_access` (`item_id`);

CREATE UNIQUE INDEX `user_by_username_user_id_unique` on `user_by_username` (`user_id`);

CREATE UNIQUE INDEX `user_by_email_user_id_unique` on `user_by_email` (`user_id`);

CREATE UNIQUE INDEX `session_states_friendly_name_unique` on `session_states` (`friendly_name`);

CREATE INDEX `idx_session_ip_address` on `session` (`ip_address`);

CREATE INDEX `idx_session_expires_at` on `session` (`expires_at`);

CREATE INDEX `idx_session_login_nonce_session` on `session_login_nonce` (`session_id`);

CREATE INDEX `idx_session_logged_in_user` on `session_logged_in` (`user_id`);

CREATE INDEX `idx_password_access_log_session` on `password_access_log` (`session_id`);

CREATE INDEX `idx_password_access_log_item` on `password_access_log` (`item_id`);

CREATE INDEX `idx_password_access_log_accessed_at` on `password_access_log` (`accessed_at`);

CREATE INDEX `idx_email_sent_at` on `email` (`sent_at`);

CREATE INDEX `idx_email_recipient` on `email` (`recipient_user_id`);

CREATE UNIQUE INDEX `household_join_request_email_id_unique` on `household_join_request` (`email_id`);

CREATE INDEX `idx_household_join_request_pair` on `household_join_request` (`user_id`, `household_id`, `expires_at`);

CREATE INDEX `idx_household_join_request_expires_at` on `household_join_request` (`expires_at`);

CREATE UNIQUE INDEX `email_verify_request_email_id_unique` on `email_verify_request` (`email_id`);

CREATE INDEX `idx_email_verify_request_user` on `email_verify_request` (`user_id`);

CREATE INDEX `idx_email_verify_request_address` on `email_verify_request` (`email_address`);

CREATE INDEX `idx_email_verify_request_expires_at` on `email_verify_request` (`expires_at`);

CREATE UNIQUE INDEX `session_twostep_request_session_id_unique` on `session_twostep_request` (`session_id`);

CREATE UNIQUE INDEX `session_twostep_request_email_id_unique` on `session_twostep_request` (`email_id`);

CREATE INDEX `idx_session_twostep_request_expires_at` on `session_twostep_request` (`expires_at`);

-- Fixed IDs: SessionState in sessions.ts refers to them
INSERT INTO session_states (session_state_id, friendly_name, is_valid) VALUES
  (1, 'LOGIN_NONCE', 0),
  (2, 'NEEDS_2FA_EMAIL', 0),
  (3, 'LOGGED_IN', 1),
  (4, 'LOGGED_OUT_OR_EXPIRED', 0),
  (5, 'REVOKED', 0);
