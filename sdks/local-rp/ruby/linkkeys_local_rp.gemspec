# frozen_string_literal: true

require_relative 'lib/linkkeys_local_rp/version'

Gem::Specification.new do |spec|
  spec.name = 'linkkeys_local_rp'
  spec.version = LinkkeysLocalRp::VERSION
  spec.summary = 'LinkKeys DNS-less local RP identity SDK (Ruby)'
  spec.description = <<~DESC
    SDK for LinkKeys' DNS-less local RP identity mode: lets a locally
    installed app (LAN jukebox, desktop tool, self-hosted service with no
    public DNS) use LinkKeys for login without running its own DNS-pinned
    relying party. All keys are post-quantum: ML-DSA-65 signs and the
    X-Wing hybrid KEM (ML-KEM-768 + X25519) encrypts. Built on the
    `openssl` gem >= 4.1 with OpenSSL >= 3.5 (ML-DSA-65, ML-KEM-768,
    X25519, SHAKE256/SHA3-256, AES-256-GCM, ChaCha20-Poly1305, HKDF,
    TLS 1.3 and its exporter) and stdlib `resolv` (DNS TXT lookups for
    `_linkkeys`/`_linkkeys_apis` records).
  DESC
  spec.authors = ['LinkKeys']
  spec.license = 'MIT'
  spec.required_ruby_version = '>= 3.1'

  spec.files = Dir['lib/**/*.rb'] + ['README.md']
  spec.require_paths = ['lib']

  # 4.1 adds PKey#encapsulate/#decapsulate (ML-KEM) and Digest#squeeze
  # (SHAKE256 of any length), which the X-Wing KEM needs. The default gem of
  # Ruby 3.4 (3.3.x) has neither.
  spec.add_dependency 'openssl', '~> 4.1'

  spec.metadata['rubygems_mfa_required'] = 'true'
end
