(* A fake LinkKeys TCP server for the SDK's network tests.

   Each [dial] of the transport this module returns makes a Unix socket
   pair and forks a child. The child acts like a LinkKeys server on its end:
   a TLS 1.3 handshake with a throwaway self-signed ECDSA P-256 certificate
   (like the real server), then the channel binding on the first frame, then
   one request. The child reports every frame that it received to the
   parent through a pipe. [finish] collects those reports.

   [bind] decides the bind reply. It gets THIS session's exporter value
   (read by the server side of ocaml-tls), so a test can make a good proof,
   a proof over another exporter (a relayed proof), a proof with the wrong
   role, and so on. *)

open Linkkeys_local_rp

type connection = {
  dialed : string;
  bind_frame : string option; (* The first frame, as received. *)
  request : string option; (* The second frame: [None] when the client sent none. *)
  cipher : string option; (* The TLS 1.3 suite that the handshake chose, for example "AES_256_GCM_SHA384". *)
}

type t = {
  handle : service:string -> op:string -> string -> string; (* Payload -> reply envelope. *)
  bind : exporter:string -> string; (* Bind reply envelope. *)
  ciphers : Tls.Ciphersuite.ciphersuite list option; (* [None]: the ocaml-tls default list. *)
  mutable children : (int * Unix.file_descr * string) list;
}

let reply_envelope ?(status = 0) ?error (payload : string) : string =
  Cbor.encode
    (Cbor.Map
       ([ (Cbor.Text "v", Cbor.Int 1); (Cbor.Text "status", Cbor.Int status) ]
       @ (match error with Some e -> [ (Cbor.Text "error", Cbor.Text e) ] | None -> [])
       @ [ (Cbor.Text "payload", Cbor.Tag (24, Cbor.Bytes payload)) ]))

(* A domain signing identity of the fake server: an ML-DSA-65 key pair. *)
type identity = { domain : string; public_key : string; private_key : string }

let make_identity (domain : string) : identity =
  let public_key, private_key = Crypto.generate_signing_keypair () in
  { domain; public_key; private_key }

let fingerprint (id : identity) : string = Crypto.fingerprint id.public_key

(* A bind reply with [identity]'s proof. Optional changes make bad proofs. *)
let bind_reply ?(role = "server") ?exporter_override ?client_domain (id : identity) ~(exporter : string) : string =
  let exporter = Option.value exporter_override ~default:exporter in
  let server_proof =
    Channel_binding.make_proof ~domain:id.domain ~role ~exporter ~public_key:id.public_key id.private_key
  in
  reply_envelope (Types.Channel_bind_response.to_cbor { server_proof; client_domain })

let certificate () =
  Crypto.ensure_rng ();
  let now = Unix.gettimeofday () in
  let priv = X509.Private_key.generate `P256 in
  let dn = [ X509.Distinguished_name.(Relative_distinguished_name.singleton (CN "throwaway.example.test")) ] in
  let csr = Result.get_ok (X509.Signing_request.create dn priv) in
  let ptime t = Option.get (Ptime.of_float_s t) in
  let cert = Result.get_ok (X509.Signing_request.sign csr ~valid_from:(ptime (now -. 86400.)) ~valid_until:(ptime (now +. 86400.)) priv dn) in
  (cert, priv)

let raw_write fd s = Tls_client.raw_write fd (Cstruct.of_string s)

(* Serve one connection on [fd]. Returns what the client sent. *)
let serve (t : t) (fd : Unix.file_descr) : string option * string option * string option =
  let cert, priv = certificate () in
  let config = Tls.Config.server ?ciphers:t.ciphers ~certificates:(`Single ([ cert ], priv)) ~version:(`TLS_1_3, `TLS_1_3) () in
  let state = ref (Tls.Engine.server config) in
  let inbuf = ref "" in
  let rec read_exact n =
    if String.length !inbuf >= n then begin
      let r = String.sub !inbuf 0 n in
      inbuf := String.sub !inbuf n (String.length !inbuf - n);
      r
    end
    else
      match Tls.Engine.handle_tls !state (Tls_client.raw_read fd) with
      | Ok (st, _, `Response resp, `Data data) ->
        state := st;
        Option.iter (Tls_client.raw_write fd) resp;
        Option.iter (fun d -> inbuf := !inbuf ^ Cstruct.to_string d) data;
        read_exact n
      | Error (_, `Response resp) ->
        Tls_client.raw_write fd resp;
        failwith "fake server TLS failure"
  in
  let send s =
    Rpc.send_frame
      (fun chunk ->
        match Tls.Engine.send_application_data !state [ Cstruct.of_string chunk ] with
        | Some (st, out) ->
          state := st;
          Tls_client.raw_write fd out
        | None -> failwith "fake server not ready")
      s
  in
  match Rpc.read_frame read_exact with
  | exception _ -> (None, None, None)
  | bind_frame -> (
    let epoch = match Tls.Engine.epoch !state with Ok e -> e | Error () -> failwith "no epoch" in
    let cipher =
      Some
        (match epoch.ciphersuite with
        | `AES_128_GCM_SHA256 -> "AES_128_GCM_SHA256"
        | `AES_256_GCM_SHA384 -> "AES_256_GCM_SHA384"
        | `CHACHA20_POLY1305_SHA256 -> "CHACHA20_POLY1305_SHA256"
        | other -> Format.asprintf "%a" Tls.Ciphersuite.pp_ciphersuite other)
    in
    let exporter =
      Cstruct.to_string (Tls.Engine.export_key_material epoch Channel_binding.exporter_label Channel_binding.exporter_len)
    in
    send (t.bind ~exporter);
    match Rpc.read_frame read_exact with
    | exception _ -> (Some bind_frame, None, cipher)
    | request ->
      let m = Cbor.as_map (Cbor.decode request) in
      let payload = match Cbor.field m "payload" with Some (Cbor.Tag (24, Cbor.Bytes b)) -> b | _ -> "" in
      send (t.handle ~service:(Cbor.field_text m "service") ~op:(Cbor.field_text m "op") payload);
      (Some bind_frame, Some request, cipher))

let read_all (fd : Unix.file_descr) : string =
  let buf = Buffer.create 1024 and chunk = Bytes.create 4096 in
  let rec go () =
    let n = try Unix.read fd chunk 0 4096 with Unix.Unix_error _ -> 0 in
    if n > 0 then begin
      Buffer.add_subbytes buf chunk 0 n;
      go ()
    end
  in
  go ();
  Buffer.contents buf

let create ?ciphers ~bind ~handle () : t = { bind; handle; ciphers; children = [] }

let transport (t : t) : Transport.t =
  {
    dial =
      (fun addr ->
        let client_fd, server_fd = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
        let pipe_r, pipe_w = Unix.pipe () in
        match Unix.fork () with
        | 0 ->
          Unix.close client_fd;
          Unix.close pipe_r;
          let report = try serve t server_fd with _ -> (None, None, None) in
          let oc = Unix.out_channel_of_descr pipe_w in
          Marshal.to_channel oc (report : string option * string option * string option) [];
          close_out oc;
          (* Stay connected until the client closes its end. *)
          ignore (read_all server_fd);
          Unix._exit 0
        | pid ->
          Unix.close server_fd;
          Unix.close pipe_w;
          t.children <- t.children @ [ (pid, pipe_r, addr) ];
          client_fd);
  }

(* Collect the reports of every connection so far, in dial order. Call it
   after the client closed its connections. *)
let finish (t : t) : connection list =
  let out =
    List.map
      (fun (pid, pipe_r, dialed) ->
        let ic = Unix.in_channel_of_descr pipe_r in
        let bind_frame, request, cipher =
          try (Marshal.from_channel ic : string option * string option * string option) with End_of_file -> (None, None, None)
        in
        close_in ic;
        ignore (Unix.waitpid [] pid);
        { dialed; bind_frame; request; cipher })
      t.children
  in
  t.children <- [];
  out

(* DNS for [domain]: [_linkkeys] pins [fingerprints], and [_linkkeys_apis]
   names the TCP endpoint. *)
let dns ~(domain : string) ~(fingerprints : string list) : Dns.resolver =
  {
    Dns.txt_lookup =
      (fun name ->
        if name = "_linkkeys." ^ domain then [ "v=lk1 " ^ String.concat " " (List.map (fun f -> "fp=" ^ f) fingerprints) ]
        else if name = "_linkkeys_apis." ^ domain then [ "v=lk1 tcp=" ^ domain ^ ":7443" ]
        else raise (Dns.Dns_parse_error ("no fake record for " ^ name)));
  }

(* The service and op of a raw request frame. *)
let service_op (frame : string) : string * string =
  let m = Cbor.as_map (Cbor.decode frame) in
  (Cbor.field_text m "service", Cbor.field_text m "op")

let payload_of (frame : string) : string =
  match Cbor.field (Cbor.as_map (Cbor.decode frame)) "payload" with Some (Cbor.Tag (24, Cbor.Bytes b)) -> b | _ -> ""
