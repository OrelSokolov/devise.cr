# db/schema.cr — codegen input for the spec models (active_record_cr 0.2:
# the Rails schema.rb-syntax DSL replaced db/schema.yml; one column per
# line, fixed option order — see codegen_runner.cr). The spec files
# create these tables themselves (CREATE TABLE IF NOT EXISTS against
# DEVISE_TEST_URL); this file only feeds the compile-time attribute
# generation, it is never executed.
ActiveRecord::Schema[8.1].define(version: 0) do
  create_table "users", force: :cascade do |t|
    t.string "email"
    t.string "encrypted_password"
    t.datetime "remember_created_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at"
  end

  # Sessions/JWT unit specs: own table (the th_users pattern) — spec files
  # load in readdir order, a shared users table made the fixtures depend
  # on oracle_spec.cr loading first.
  create_table "sess_users", force: :cascade do |t|
    t.string "email"
    t.string "encrypted_password"
    t.datetime "remember_created_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at"
  end

  create_table "members", force: :cascade do |t|
    t.string "email", null: false
    t.string "encrypted_password", null: false
    t.string "reset_password_token"
    t.datetime "reset_password_sent_at"
    t.string "confirmation_token"
    t.datetime "confirmed_at"
    t.datetime "confirmation_sent_at"
    t.string "unconfirmed_email"
    t.integer "failed_attempts", null: false
    t.string "unlock_token"
    t.datetime "locked_at"
    t.integer "sign_in_count"
    t.datetime "current_sign_in_at"
    t.datetime "last_sign_in_at"
    t.string "current_sign_in_ip"
    t.string "last_sign_in_ip"
    t.datetime "created_at", null: false
    t.datetime "updated_at"
  end

  create_table "devise_refresh_tokens", force: :cascade do |t|
    t.integer "user_id", null: false
    t.string "token_hash", null: false
    t.datetime "expires_at", null: false
    t.datetime "revoked_at"
    t.datetime "created_at", null: false
  end

  create_table "oauth_users", force: :cascade do |t|
    t.string "provider"
    t.string "uid"
    t.string "email"
    t.string "encrypted_password", null: false
    t.string "name"
    t.string "image"
    t.datetime "remember_created_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at"
  end

  create_table "http_users", force: :cascade do |t|
    t.string "email"
    t.string "encrypted_password"
    t.string "reset_password_token"
    t.datetime "reset_password_sent_at"
    t.datetime "remember_created_at"
    t.string "confirmation_token"
    t.datetime "confirmed_at"
    t.datetime "confirmation_sent_at"
    t.string "unconfirmed_email"
    t.integer "failed_attempts", null: false
    t.string "unlock_token"
    t.datetime "locked_at"
    t.integer "sign_in_count", null: false
    t.datetime "current_sign_in_at"
    t.datetime "last_sign_in_at"
    t.string "current_sign_in_ip"
    t.string "last_sign_in_ip"
    t.string "provider"
    t.string "uid"
    t.datetime "created_at", null: false
    t.datetime "updated_at"
  end

  create_table "th_users", force: :cascade do |t|
    t.string "email"
    t.string "encrypted_password"
    t.datetime "remember_created_at"
    t.datetime "confirmed_at"
    t.datetime "created_at", null: false
    t.datetime "updated_at"
  end
end
