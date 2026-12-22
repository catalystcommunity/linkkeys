(* Find the compile and link flags of OpenSSL libcrypto (3.5 or later) with
   pkg-config. Without pkg-config, fall back to plain [-lcrypto]. The C stubs
   refuse to compile against an OpenSSL older than 3.5. *)

module C = Configurator.V1

let () =
  C.main ~name:"linkkeys_local_rp_openssl" (fun c ->
      let default : C.Pkg_config.package_conf = { libs = [ "-lcrypto" ]; cflags = [] } in
      let conf =
        match C.Pkg_config.get c with
        | None -> default
        | Some pc -> (
          match C.Pkg_config.query_expr_err pc ~package:"libcrypto" ~expr:"libcrypto >= 3.5" with
          | Ok conf -> conf
          | Error _ -> default)
      in
      C.Flags.write_sexp "c_flags.sexp" conf.cflags;
      C.Flags.write_sexp "c_library_flags.sexp" conf.libs)
