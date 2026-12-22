defmodule LinkkeysLocalRp.CallbackFormTest do
  @moduledoc """
  Form POST on both sides of the browser flow (docs/post-quantum-migration.md
  D8): the begin form (target + fields + auto-submit page) and the callback
  form body (`encrypted_token`).
  """

  use ExUnit.Case, async: true

  alias LinkkeysLocalRp.Begin
  alias LinkkeysLocalRp.Begin.LocalLoginRedirect
  alias LinkkeysLocalRp.Browser
  alias LinkkeysLocalRp.Complete
  alias LinkkeysLocalRp.Identity

  @now ~U[2026-12-21 12:00:00Z]

  describe "encrypted_token_from_request/3" do
    test "reads the POST form body" do
      assert {:ok, "abc_-123"} = Complete.encrypted_token_from_request("POST", "encrypted_token=abc_-123", nil)
      assert {:ok, "abc"} = Complete.encrypted_token_from_request("post", "x=1&encrypted_token=abc&y=2", "ignored=1")
    end

    test "the POST body wins; a query token on a POST is not read" do
      assert {:error, :missing_encrypted_token} =
               Complete.encrypted_token_from_request("POST", "x=1", "encrypted_token=from-query")
    end

    test "still reads ?encrypted_token= on a GET for one release" do
      assert {:ok, "abc"} = Complete.encrypted_token_from_request("GET", nil, "encrypted_token=abc")
    end

    test "refuses a missing, empty, or duplicate token and other methods" do
      assert {:error, :missing_encrypted_token} = Complete.encrypted_token_from_request("POST", "", nil)
      assert {:error, :missing_encrypted_token} = Complete.encrypted_token_from_request("POST", "encrypted_token=", nil)

      assert {:error, :duplicate_encrypted_token} =
               Complete.encrypted_token_from_request("POST", "encrypted_token=a&encrypted_token=b", nil)

      assert {:error, :method_not_allowed} = Complete.encrypted_token_from_request("PUT", "encrypted_token=a", nil)
    end
  end

  describe "begin form POST" do
    setup do
      %{identity: Identity.generate_local_rp_identity(app_name: "Form App", now: @now)}
    end

    test "begin_local_login/1 returns a form target and fields", %{identity: id} do
      {%LocalLoginRedirect{} = redirect, _pending} =
        Begin.begin_local_login(
          key_material: id,
          callback_url: "http://app.lan:8080/callback",
          user_domain: "alice@example.test",
          now: @now,
          dns: fn _ -> {:error, :no_fake_record} end
        )

      assert redirect.form_action == "https://example.test/auth/local-rp"
      assert [{"signed_request", signed_request}, {"username", "alice"}] = redirect.form_fields
      assert String.starts_with?(redirect.redirect_url, redirect.form_action <> "?")
      assert URI.decode_query(URI.parse(redirect.redirect_url).query)["signed_request"] == signed_request

      page = LocalLoginRedirect.auto_submit_page(redirect)
      assert page =~ ~s(<form method="post" action="https://example.test/auth/local-rp")
      assert page =~ ~s(name="signed_request" value="#{signed_request}")
      assert page =~ ~s(name="username" value="alice")
      assert page =~ "<button type=\"submit\">Continue</button>"
      assert page =~ "<noscript>"
    end

    test "the auto-submit page escapes every value" do
      page = Browser.auto_submit_page("https://idp.example/a?b=\"c\"", [{"f<", "v\"><script>&'"}])
      refute page =~ "<script>&"
      assert page =~ ~s(action="https://idp.example/a?b=&quot;c&quot;")
      assert page =~ ~s(name="f&lt;" value="v&quot;&gt;&lt;script&gt;&amp;&#39;")
    end
  end
end
