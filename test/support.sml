(* support.sml -- shared helpers for the RSA test suites. *)

structure Support =
struct
  structure B = BigInt

  (* hex string -> arbitrary-precision integer (big-endian, unsigned) *)
  fun bigFromHex h =
    let
      val bytes = Rsa.fromHex h
      val b256  = B.fromInt 256
      fun loop (i, acc) =
        if i >= String.size bytes then acc
        else loop (i + 1,
                   B.add (B.mul (acc, b256),
                          B.fromInt (Char.ord (String.sub (bytes, i)))))
    in loop (0, B.fromInt 0) end

  fun pubOfHex (nh, eh) : Rsa.pubkey = { n = bigFromHex nh, e = bigFromHex eh }

  fun privOfHex (nh, eh, dh, ph, qh, dph, dqh, qih) : Rsa.privkey =
    { n = bigFromHex nh, e = bigFromHex eh, d = bigFromHex dh
    , p = bigFromHex ph, q = bigFromHex qh
    , dp = bigFromHex dph, dq = bigFromHex dqh, qinv = bigFromHex qih }

  (* flip the last byte of a byte string (to forge a tampered signature) *)
  fun tamper s =
    let
      val n = String.size s
      val last = Char.ord (String.sub (s, n - 1))
      val flipped = Char.chr (if last = 0 then 1 else last - 1)
    in String.substring (s, 0, n - 1) ^ String.str flipped end

  (* deterministic byte source: the concatenation of SHA-256(seed || counter)
     for counter = 1,2,3,...  This is reproducible and byte-identical under
     MLton and Poly/ML (it avoids any host-int-width or Word-width dependence).
     Returns a fresh, stateful [int -> string]. *)
  fun makeRng seed =
    let
      val seedStr = "sml-rsa-test-rng:" ^ Int.toString seed ^ ":"
      val counter = ref 0
      val buf = ref ""
      fun refill () =
        ( counter := !counter + 1
        ; buf := !buf ^ Sha256.digest (seedStr ^ Int.toString (!counter)) )
      fun bytes n =
        ( while String.size (!buf) < n do refill ()
        ; let val out = String.substring (!buf, 0, n)
          in buf := String.extract (!buf, n, NONE); out end )
    in bytes end
end
