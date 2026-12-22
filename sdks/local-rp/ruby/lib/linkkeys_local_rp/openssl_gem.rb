# frozen_string_literal: true

# This SDK needs the `openssl` gem 4.1 or later on OpenSSL 3.5 or later:
# ML-DSA-65 and ML-KEM-768 keys, `PKey#encapsulate` / `PKey#decapsulate`,
# `Digest#squeeze` (SHAKE256), and `SSLSocket#export_keying_material`. The
# default gem of Ruby 3.4 (3.3.x) has no KEM methods. Activate the newer gem
# before the first `require 'openssl'`, so that a script that runs without
# Bundler does not load the default gem. Require this file before anything
# else in the SDK, and before your app requires 'openssl'.
gem 'openssl', '>= 4.1' if defined?(Gem) && !defined?(OpenSSL::VERSION)
require 'openssl'

unless OpenSSL::PKey::PKey.method_defined?(:encapsulate) && OpenSSL::Digest.method_defined?(:squeeze)
  raise LoadError, "linkkeys_local_rp needs the openssl gem >= 4.1 (loaded #{OpenSSL::VERSION}); " \
                   'require linkkeys_local_rp before openssl, or add the gem to your Gemfile'
end
