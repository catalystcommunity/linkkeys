(* Client TLS for the LinkKeys TCP port (docs/post-quantum-migration.md
   section 2.1).

   The server certificate carries NO trust. Each LinkKeys server makes a
   throwaway self-signed certificate (ECDSA P-256) at startup, and no party
   pins it. The server proves its domain after the handshake with a channel
   binding proof over the TLS 1.3 exporter ([Channel_binding], [Rpc]).

   So this module:
   - speaks TLS 1.3 only (TLS 1.2 has no RFC 8446 exporter);
   - offers the X25519 group. ocaml-tls 0.17 has no X25519MLKEM768, so the
     hybrid post-quantum group is not available here. The binding signature
     (ML-DSA-65) still makes the server authentication post-quantum;
   - accepts any server certificate ([accept_any_certificate]), but the
     ocaml-tls engine still verifies the server's CertificateVerify
     signature with the public key of the leaf certificate that the server
     sent: the handshake itself is not disabled. A server that does not hold
     the private key of its certificate fails the handshake;
   - reads the exporter value with [Tls.Engine.export_key_material] and no
     context. For TLS 1.3, ocaml-tls computes
     HKDF-Expand-Label(Derive-Secret(exporter_master_secret, label, ""),
     "exporter", Hash(""), 32), the same value as rustls with [None].

   [tls] (ocaml-tls) is a pure state machine with no blocking I/O driver.
   This module drives [Tls.Engine] directly over a blocking
   [Unix.file_descr], so the SDK needs no async runtime. *)

exception Error of string

let extract_hostname (host_port : string) : string =
  match String.rindex_opt host_port ':' with
  | None -> host_port
  | Some idx -> if idx = 0 then host_port else String.sub host_port 0 idx

(* Accept every certificate chain. [Ok None] means "no trust anchor": the
   engine still keeps the first certificate as the peer certificate and
   verifies the handshake signature against its key
   ([Handshake_common.validate_chain] and [answer_certificate_verify] in
   ocaml-tls). An empty chain is refused. *)
let accept_any_certificate : X509.Authenticator.t =
 fun ?ip:_ ~host:_ certs -> match certs with [] -> Error `EmptyCertificateChain | _ :: _ -> Ok None

(* ------------------------------------------------------------------ *)
(* Blocking TLS byte-stream over a raw Unix socket                     *)
(* ------------------------------------------------------------------ *)

type t = { fd : Unix.file_descr; mutable state : Tls.Engine.state; mutable inbuf : string }

let raw_write (fd : Unix.file_descr) (data : Cstruct.t) : unit =
  if Cstruct.length data > 0 then begin
    let s = Cstruct.to_bytes data in
    let n = Bytes.length s in
    let off = ref 0 in
    while !off < n do
      let written =
        try Unix.write fd s !off (n - !off) with Unix.Unix_error (e, _, _) -> raise (Error ("socket write: " ^ Unix.error_message e))
      in
      off := !off + written
    done
  end

let raw_read (fd : Unix.file_descr) : Cstruct.t =
  let buf = Bytes.create 65536 in
  let n =
    try Unix.read fd buf 0 (Bytes.length buf) with Unix.Unix_error (e, _, _) -> raise (Error ("socket read: " ^ Unix.error_message e))
  in
  if n = 0 then raise (Error "connection closed by peer during TLS handshake")
  else Cstruct.of_bytes ~len:n buf

(* Drive the handshake to completion, feeding [state]'s initial ClientHello
   ([initial]) and then alternating read/[Tls.Engine.handle_tls] until the
   engine reports the handshake is no longer in progress. *)
let handshake (fd : Unix.file_descr) (config : Tls.Config.client) : Tls.Engine.state =
  let state, initial = Tls.Engine.client config in
  raw_write fd initial;
  let rec loop state =
    if not (Tls.Engine.handshake_in_progress state) then state
    else begin
      let incoming = raw_read fd in
      match Tls.Engine.handle_tls state incoming with
      | Ok (state', eof, `Response resp, `Data _) ->
        (match resp with Some r -> raw_write fd r | None -> ());
        (match eof with
        | Some `Eof -> raise (Error "peer closed the connection during the TLS handshake")
        | None -> ());
        loop state'
      | Error (failure, `Response resp) ->
        raw_write fd resp;
        raise (Error (Tls.Engine.string_of_failure failure))
    end
  in
  loop state

(* The client config: TLS 1.3 only, X25519, any certificate (see the
   module docs for why that is safe). *)
let client_config ?peer_name () : Tls.Config.client =
  Tls.Config.client ~authenticator:accept_any_certificate ?peer_name ~version:(`TLS_1_3, `TLS_1_3) ~groups:[ `X25519 ] ()

(* Connect a TLS 1.3 client session over [fd] (an already-connected raw TCP
   socket, per the injected [Transport]), with no client certificate.
   Raises [Error] on any handshake failure. The caller must bind the
   session ([Rpc]) before it sends a request. *)
let connect ~(server_hostname : string) (fd : Unix.file_descr) : t =
  (* The TLS engine draws its randoms and key shares from the default
     Mirage RNG: seed it first (a process can reach this before any other
     SDK call has used randomness). *)
  Crypto.ensure_rng ();
  let peer_name : [ `host ] Domain_name.t option =
    match Domain_name.of_string server_hostname with
    | Error _ -> None
    | Ok raw -> ( match Domain_name.host raw with Ok h -> Some h | Error _ -> None)
  in
  let state = handshake fd (client_config ?peer_name ()) in
  { fd; state; inbuf = "" }

(* The 32-byte exporter value of an established TLS 1.3 session: label
   [Channel_binding.exporter_label], no context (not an empty one). *)
let exporter (t : t) : string =
  match Tls.Engine.epoch t.state with
  | Error () -> raise (Error "TLS session has no established epoch")
  | Ok epoch ->
    if epoch.protocol_version <> `TLS_1_3 then raise (Error "TLS session is not TLS 1.3");
    Cstruct.to_string (Tls.Engine.export_key_material epoch Channel_binding.exporter_label Channel_binding.exporter_len)

(* Write [data] as one or more TLS application-data records. *)
let write (t : t) (data : string) : unit =
  match Tls.Engine.send_application_data t.state [ Cstruct.of_string data ] with
  | None -> raise (Error "TLS session is not ready to send application data")
  | Some (state', out) ->
    t.state <- state';
    raw_write t.fd out

(* Read application data off the wire until at least [n] bytes are
   available in [t]'s internal buffer, then return and consume exactly [n]
   of them. *)
let read_exact (t : t) (n : int) : string =
  let rec fill () =
    if String.length t.inbuf >= n then ()
    else begin
      let incoming = raw_read t.fd in
      match Tls.Engine.handle_tls t.state incoming with
      | Ok (state', eof, `Response resp, `Data data) ->
        t.state <- state';
        (match resp with Some r -> raw_write t.fd r | None -> ());
        (match data with Some d -> t.inbuf <- t.inbuf ^ Cstruct.to_string d | None -> ());
        (match eof with
        | Some `Eof -> if String.length t.inbuf < n then raise (Error "connection closed before expected bytes were received")
        | None -> ());
        fill ()
      | Error (failure, `Response resp) ->
        raw_write t.fd resp;
        raise (Error (Tls.Engine.string_of_failure failure))
    end
  in
  fill ();
  let result = String.sub t.inbuf 0 n in
  t.inbuf <- String.sub t.inbuf n (String.length t.inbuf - n);
  result

let close (t : t) : unit =
  let state', out = Tls.Engine.send_close_notify t.state in
  t.state <- state';
  (try raw_write t.fd out with _ -> ());
  try Unix.close t.fd with _ -> ()
