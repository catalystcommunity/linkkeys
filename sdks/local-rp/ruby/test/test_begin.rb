# frozen_string_literal: true

require_relative 'test_helper'

class TestBegin < Minitest::Test
  def setup
    @now = Time.utc(2026, 1, 1)
    @material = LinkkeysLocalRp.generate_local_rp_identity(
      LinkkeysLocalRp::Identity::GenerateLocalRpIdentityConfig.new(app_name: 'Test App', now: @now)
    )
  end

  # Discovery is exercised in test_browser.rb; a resolver that fails keeps
  # the redirect on the identity domain and keeps this test offline.
  class OfflineDns
    def txt_lookup(_name)
      raise 'offline'
    end
  end

  def begin_login(identity)
    LinkkeysLocalRp.begin_local_login(LinkkeysLocalRp::Begin::BeginLocalLoginConfig.new(
      key_material: @material, callback_url: 'http://localhost/callback', user_domain: identity, now: @now,
      dns: OfflineDns.new
    ))
  end

  def test_identity_input_controls_destination_and_username_hint
    redirect, pending = begin_login('Alice+work@ID.Example.TEST')
    assert redirect.redirect_url.end_with?('&username=Alice%2Bwork')
    assert_equal 'id.example.test', pending.user_domain
    redirect, = begin_login('example.test')
    refute_includes redirect.redirect_url, 'username='
  end

  def test_begin_returns_a_post_form_with_the_signed_request
    redirect, = begin_login('alice@example.test')
    form = redirect.form
    assert_equal 'https://example.test/auth/local-rp', form.action
    query = URI.decode_www_form(URI.parse(redirect.redirect_url).query).to_h
    assert_equal [['signed_request', query['signed_request']], %w[username alice]], form.fields
    html = form.auto_submit_html
    assert_includes html, 'method="post" action="https://example.test/auth/local-rp"'
    assert_includes html, %(name="signed_request" value="#{query['signed_request']}")
    assert_includes html, '<button type="submit">Continue</button>'

    signed = LinkkeysLocalRp::UrlParams.b64url_decode(query['signed_request'])
    assert_operator signed.bytesize, :>, 8000, 'a post-quantum signed request is large'
    redirect, = begin_login('example.test')
    assert_equal ['signed_request'], redirect.form.fields.map(&:first)
  end

  def test_malformed_identity_input_is_rejected
    %w[alice alice@@example.test https://example.test].each do |identity|
      assert_raises(LinkkeysLocalRp::Begin::Error) { begin_login(identity) }
    end
  end
end
