(* test_rsa.sml -- RSA test suite.

   Anchored on the official PKCS#1 v2.1 test vectors (the files referenced by
   RFC 8017): RSASSA-PKCS1-v1_5 signatures, RSAES-OAEP encryption and
   RSASSA-PSS signatures are checked byte-for-byte against Example 1.1 of each
   file.  The remaining suites exercise round-trips (PKCS#1 v1.5 encryption,
   deterministic key generation, DER/PEM key import) and tamper rejection. *)

structure RsaTests =
struct
  open Harness
  open Support

  val h = Rsa.fromHex
  val SHA1 = Rsa.SHA1

  (* the two official 1024-bit keys *)
  val keyB_pub  = pubOfHex (Vectors.keyB_n, Vectors.keyB_e)
  val keyB_priv = privOfHex ( Vectors.keyB_n, Vectors.keyB_e, Vectors.keyB_d
                            , Vectors.keyB_p, Vectors.keyB_q
                            , Vectors.keyB_dp, Vectors.keyB_dq, Vectors.keyB_qinv )
  val keyA_pub  = pubOfHex (Vectors.keyA_n, Vectors.keyA_e)
  val keyA_priv = privOfHex ( Vectors.keyA_n, Vectors.keyA_e, Vectors.keyA_d
                            , Vectors.keyA_p, Vectors.keyA_q
                            , Vectors.keyA_dp, Vectors.keyA_dq, Vectors.keyA_qinv )

  fun suiteHex () =
    ( section "hex helpers"
    ; checkString "toHex round-trip" ("00ff10abcd", Rsa.toHex (h "00ff10abcd"))
    ; checkString "fromHex ignores spaces" (h "deadbeef", Rsa.fromHex "de ad\nbe ef")
    ; checkRaises  "fromHex odd length" (fn () => Rsa.fromHex "abc") )

  fun suiteV15Sign () =
    let
      val msg = h Vectors.v15_msg
      val sgn = Rsa.sign { priv = keyB_priv, hash = SHA1, msg = msg }
    in
      section "RSASSA-PKCS1-v1_5 (official vector, Key B, SHA-1)";
      checkString "signature matches RFC 8017 Example 1.1"
        (Vectors.v15_sig, Rsa.toHex sgn);
      check "verify accepts the genuine signature"
        (Rsa.verify { pub = keyB_pub, hash = SHA1, msg = msg, sgn = sgn });
      check "verify rejects a tampered signature"
        (not (Rsa.verify { pub = keyB_pub, hash = SHA1, msg = msg, sgn = tamper sgn }));
      check "verify rejects a tampered message"
        (not (Rsa.verify { pub = keyB_pub, hash = SHA1, msg = msg ^ "\000", sgn = sgn }))
    end

  fun suitePss () =
    let
      val msg  = h Vectors.pss_msg
      val salt = h Vectors.pss_salt
      val sgn  = Rsa.signPss { priv = keyB_priv, hash = SHA1, salt = salt, msg = msg }
    in
      section "RSASSA-PSS (official vector, Key B, SHA-1, 20-byte salt)";
      checkString "signature matches PKCS#1 v2.1 PSS Example 1.1"
        (Vectors.pss_sig, Rsa.toHex sgn);
      check "verifyPss accepts the genuine signature"
        (Rsa.verifyPss { pub = keyB_pub, hash = SHA1, saltLen = 20, msg = msg, sgn = sgn });
      check "verifyPss accepts the vector signature byte string"
        (Rsa.verifyPss { pub = keyB_pub, hash = SHA1, saltLen = 20, msg = msg, sgn = h Vectors.pss_sig });
      check "verifyPss rejects a tampered signature"
        (not (Rsa.verifyPss { pub = keyB_pub, hash = SHA1, saltLen = 20, msg = msg, sgn = tamper sgn }))
    end

  fun suiteOaep () =
    let
      val msg  = h Vectors.oaep_msg
      val seed = h Vectors.oaep_seed
      val ct   = Rsa.encryptOaep { pub = keyA_pub, hash = SHA1, label = "", seed = seed, msg = msg }
    in
      section "RSAES-OAEP (official vector, Key A, SHA-1, empty label)";
      checkString "ciphertext matches PKCS#1 v2.1 OAEP Example 1.1"
        (Vectors.oaep_ct, Rsa.toHex ct);
      checkString "decrypt recovers the message"
        (Vectors.oaep_msg, Rsa.toHex (Rsa.decryptOaep { priv = keyA_priv, hash = SHA1, label = "", ct = ct }));
      checkString "decrypt of the vector ciphertext recovers the message"
        (Vectors.oaep_msg, Rsa.toHex (Rsa.decryptOaep { priv = keyA_priv, hash = SHA1, label = "", ct = h Vectors.oaep_ct }));
      checkRaises "decrypt rejects a corrupted ciphertext"
        (fn () => Rsa.decryptOaep { priv = keyA_priv, hash = SHA1, label = "", ct = tamper ct })
    end

  fun suiteV15Crypt () =
    let
      val rng = makeRng 20260621
      val msg = "attack at dawn"
      val ct  = Rsa.encrypt { pub = keyA_pub, msg = msg, randomBytes = rng }
    in
      section "RSAES-PKCS1-v1_5 encryption (round-trip, Key A)";
      checkInt "ciphertext is one modulus long" (Rsa.modulusBytes keyA_pub, String.size ct);
      checkString "decrypt recovers the message"
        (msg, Rsa.decrypt { priv = keyA_priv, ct = ct });
      checkRaises "decrypt rejects a corrupted ciphertext"
        (fn () => Rsa.decrypt { priv = keyA_priv, ct = tamper ct })
    end

  fun suiteKeygen () =
    let
      val rng = makeRng 13371337
      val { pub, priv } = Rsa.generate { bits = 512, e = bigFromHex "010001", randomBytes = rng }
      val msg = "deterministic keygen round-trip"
      val sgn = Rsa.sign { priv = priv, hash = Rsa.SHA256, msg = msg }
      val ct  = Rsa.encrypt { pub = pub, msg = "secret", randomBytes = rng }
    in
      section "key generation (deterministic, 512-bit)";
      checkInt "modulus is exactly 512 bits (64 bytes)" (64, Rsa.modulusBytes pub);
      check "sign/verify round-trip on the generated key"
        (Rsa.verify { pub = pub, hash = Rsa.SHA256, msg = msg, sgn = sgn });
      check "verify rejects the wrong message"
        (not (Rsa.verify { pub = pub, hash = Rsa.SHA256, msg = msg ^ "!", sgn = sgn }));
      checkString "encrypt/decrypt round-trip on the generated key"
        ("secret", Rsa.decrypt { priv = priv, ct = ct })
    end

  fun eqBig (a, b) = B.compare (a, b) = EQUAL

  fun suiteKeys () =
    let
      (* import a real OpenSSL key in all three on-disk forms and use it *)
      val priv  = Rsa.decodePrivatePem Fixtures.privPkcs8Pem  (* PKCS#8  *)
      val priv1 = Rsa.decodePrivatePem Fixtures.privPkcs1Pem  (* PKCS#1  *)
      val pub   = Rsa.decodePublicPem  Fixtures.pubSpkiPem    (* SPKI    *)
      val expN  = bigFromHex Fixtures.modulusHex
      val msg = "import a real PEM key, then sign with it"
      val sgn = Rsa.sign { priv = priv, hash = Rsa.SHA256, msg = msg }
      (* round-trip our own encoders *)
      val pubRT  = Rsa.decodePublicDer  (Rsa.encodePublicDer  (Rsa.pubOf priv))
      val privRT = Rsa.decodePrivateDer (Rsa.encodePrivateDer priv)
      val pemRT  = Rsa.decodePrivatePem (Rsa.encodePrivatePem priv)
      val spkiRT = Rsa.decodePublicPem  (Rsa.encodePublicPem  pub)
    in
      section "DER/PEM key import & export (real OpenSSL key)";
      check "PKCS#8 PEM modulus matches `openssl -modulus`" (eqBig (#n priv, expN));
      check "PKCS#1 PEM modulus matches `openssl -modulus`" (eqBig (#n priv1, expN));
      check "SPKI public modulus matches the private key"    (eqBig (#n pub, expN));
      check "sign with imported key; verify with imported SPKI public key"
        (Rsa.verify { pub = pub, hash = Rsa.SHA256, msg = msg, sgn = sgn });
      check "PKCS#1 RSAPublicKey DER round-trips"  (eqBig (#n pubRT, expN));
      check "PKCS#1 RSAPrivateKey DER round-trips" (eqBig (#d privRT, #d priv));
      check "PKCS#8 PEM export/import round-trips"  (eqBig (#qinv pemRT, #qinv priv));
      check "SPKI PEM export/import round-trips"     (eqBig (#n spkiRT, expN))
    end

  (* Inputs that used to make a call loop forever. *)
  fun suiteHangs () =
    let
      fun raisesRsa f = (ignore (f ()); false) handle Rsa.RSA _ => true | _ => false
      fun constBytes c n = CharVector.tabulate (n, fn _ => Char.chr c)
      (* RSAPublicKey { n = -1, e = 3 } and { n = 0, e = 3 } *)
      val negDer  = h "30060201ff020103"
      val zeroDer = h "3006020100020103"
      val neg : Rsa.pubkey = { n = B.fromInt ~1, e = B.fromInt 3 }
      val negPriv : Rsa.privkey =
        { n = B.fromInt ~1, e = #e keyB_priv, d = #d keyB_priv
        , p = #p keyB_priv, q = #q keyB_priv
        , dp = #dp keyB_priv, dq = #dq keyB_priv, qinv = #qinv keyB_priv }
      val e = bigFromHex "010001"
      (* the same bytes for three calls, then others *)
      val draws = ref 0
      fun stutter n =
        (draws := !draws + 1; constBytes (if !draws < 4 then 1 else 0x35) n)
      val { pub, priv } =
        Rsa.generate { bits = 512, e = e, randomBytes = stutter }
      (* keyB with one field damaged *)
      val { n, e = _, d, p, q, dp, dq, qinv } = keyB_priv
      fun damaged (p, dp) : Rsa.privkey =
        { n = n, e = e, d = d, p = p, q = q, dp = dp, dq = dq, qinv = qinv }
      fun signWith k = Rsa.sign { priv = k, hash = Rsa.SHA256, msg = "m" }
      val sgn = Rsa.sign { priv = priv, hash = Rsa.SHA256, msg = "m" }
      (* fifteen all-zero chunks, then usable bytes *)
      val calls = ref 0
      fun lateBytes n =
        (calls := !calls + 1; constBytes (if !calls < 16 then 0 else 7) n)
      val ct = Rsa.encrypt { pub = keyA_pub, msg = "x", randomBytes = lateBytes }
    in
      section "non-positive modulus";
      check "decodePublicDer rejects n = -1" (raisesRsa (fn () => Rsa.decodePublicDer negDer));
      check "decodePublicDer rejects n = 0"  (raisesRsa (fn () => Rsa.decodePublicDer zeroDer));
      check "decodeSpkiDer rejects n = -1"
        (raisesRsa (fn () => Rsa.decodeSpkiDer (Rsa.encodeSpkiDer neg)));
      check "decodePrivateDer rejects n = -1"
        (raisesRsa (fn () => Rsa.decodePrivateDer (Rsa.encodePrivateDer negPriv)));
      check "verify is false for n = -1"
        (not (Rsa.verify { pub = neg, hash = Rsa.SHA256, msg = "", sgn = "" }));
      check "verifyPss is false for n = -1"
        (not (Rsa.verifyPss { pub = neg, hash = Rsa.SHA256, saltLen = 0, msg = "", sgn = "" }));
      check "modulusBytes raises for n = -1" (raisesRsa (fn () => Rsa.modulusBytes neg));
      section "constant randomBytes";
      check "generate with constant bytes raises RSA"
        (raisesRsa (fn () => Rsa.generate { bits = 512, e = e, randomBytes = constBytes 1 }));
      check "generate draws again after a repeat"
        (!draws = 4 andalso not (eqBig (#p priv, #q priv)));
      checkInt "generated modulus is 512 bits" (64, Rsa.modulusBytes pub);
      check "generated key signs and verifies"
        (Rsa.verify { pub = pub, hash = Rsa.SHA256, msg = "m", sgn = sgn });
      check "encrypt with only zero bytes raises RSA"
        (raisesRsa (fn () => Rsa.encrypt { pub = keyA_pub, msg = "x", randomBytes = constBytes 0 }));
      checkString "encrypt survives 15 all-zero chunks"
        ("x", Rsa.decrypt { priv = keyA_priv, ct = ct });
      section "malformed private key";
      check "p = 0 raises RSA" (raisesRsa (fn () => signWith (damaged (B.fromInt 0, dp))));
      check "dp = -1 raises RSA" (raisesRsa (fn () => signWith (damaged (p, B.fromInt ~1))))
    end

  fun run () =
    ( suiteHex ()
    ; suiteV15Sign ()
    ; suitePss ()
    ; suiteOaep ()
    ; suiteV15Crypt ()
    ; suiteKeygen ()
    ; suiteKeys ()
    ; suiteHangs () )
end
