(* fixtures.sml -- a real OpenSSL-generated RSA key (1024-bit, e=65537),
   committed verbatim as the "real PEM/DER key" import fixture.

   Generated once with:
     openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 \
                     -pkeyopt rsa_keygen_pubexp:65537
   then exported as PKCS#8, SPKI and PKCS#1 PEM.  [fixModulusHex] is the
   modulus as reported by `openssl rsa -modulus`. *)

structure Fixtures =
struct
  val privPkcs8Pem = "-----BEGIN PRIVATE KEY-----\nMIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAKyCfCJH2ZbShjqB\n5I863p2jq/Cvgtp8qs441GCRJhSrgYimOpe4RCucaA9ptqKyVPwbvmExLtVn9dL/\nU+VQeeKTauh4DywnwkFHtymxpIPpADuFZBkv8QT4jN3yRbZrF62TQHAOUPdd2uhi\nfKbTkSNAnuTkoZ2CALK70qZ5cejLAgMBAAECgYAl+F6MSRZKjTIARMDjCckgF3tr\n8aWyo4gQ9g9A5hHksM9FHZl99ZADrVx2MAWEEA6GozCnQeUWEdjYxVxY9/qrmNUa\n63iCjNn+p4C3NjyzXOgHkojIiol14Lo8wJjlCyApM0EOGg553VUOz7YFNX6E/uNz\nLKtNlcut9NPNrnqX8QJBANQ8643h991iptcLaaEwjHqew3e31RhisEOd5l+3CbKv\nLV8AjD7Uy6KekkjFRqLzbgD076kMramXSDDQYXBrUTkCQQDQFH1tldJ/kbY0jivO\nk+sM/wSd/CTMZcWOcDElhrZyAJqxZYrp+JQWQuHlvQnXft9xmJCWa4dZdokcriPX\n6j4jAkB6hfjOXedDzRHYD2SZg3d1ynW5hUzl2QM85cj69KYKm4qrz5snIp20caqt\njAWtSK72qnA4vXL79rPcSlAWID4xAkEAsWgG2JvYcLOHKZ/dca9jxBzZjukfZrWO\njjbRcDE+9EvXmE/+9CTf/WrgtsNJ1NVzJKLzA4yCRaBunmlKXhh1CQJAPWwH/U0t\n4lbH74NFEkwNjRZ/PM7b9CRnsJ4sW9BWF0wKzZXSB+cqeUUdX0Yby4VXQghHPTmP\nNjfOUIsESUYJpw==\n-----END PRIVATE KEY-----\n"

  val pubSpkiPem = "-----BEGIN PUBLIC KEY-----\nMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCsgnwiR9mW0oY6geSPOt6do6vw\nr4LafKrOONRgkSYUq4GIpjqXuEQrnGgPabaislT8G75hMS7VZ/XS/1PlUHnik2ro\neA8sJ8JBR7cpsaSD6QA7hWQZL/EE+Izd8kW2axetk0BwDlD3XdroYnym05EjQJ7k\n5KGdggCyu9KmeXHoywIDAQAB\n-----END PUBLIC KEY-----\n"

  val privPkcs1Pem = "-----BEGIN RSA PRIVATE KEY-----\nMIICXAIBAAKBgQCsgnwiR9mW0oY6geSPOt6do6vwr4LafKrOONRgkSYUq4GIpjqX\nuEQrnGgPabaislT8G75hMS7VZ/XS/1PlUHnik2roeA8sJ8JBR7cpsaSD6QA7hWQZ\nL/EE+Izd8kW2axetk0BwDlD3XdroYnym05EjQJ7k5KGdggCyu9KmeXHoywIDAQAB\nAoGAJfhejEkWSo0yAETA4wnJIBd7a/GlsqOIEPYPQOYR5LDPRR2ZffWQA61cdjAF\nhBAOhqMwp0HlFhHY2MVcWPf6q5jVGut4gozZ/qeAtzY8s1zoB5KIyIqJdeC6PMCY\n5QsgKTNBDhoOed1VDs+2BTV+hP7jcyyrTZXLrfTTza56l/ECQQDUPOuN4ffdYqbX\nC2mhMIx6nsN3t9UYYrBDneZftwmyry1fAIw+1MuinpJIxUai824A9O+pDK2pl0gw\n0GFwa1E5AkEA0BR9bZXSf5G2NI4rzpPrDP8EnfwkzGXFjnAxJYa2cgCasWWK6fiU\nFkLh5b0J137fcZiQlmuHWXaJHK4j1+o+IwJAeoX4zl3nQ80R2A9kmYN3dcp1uYVM\n5dkDPOXI+vSmCpuKq8+bJyKdtHGqrYwFrUiu9qpwOL1y+/az3EpQFiA+MQJBALFo\nBtib2HCzhymf3XGvY8Qc2Y7pH2a1jo420XAxPvRL15hP/vQk3/1q4LbDSdTVcySi\n8wOMgkWgbp5pSl4YdQkCQD1sB/1NLeJWx++DRRJMDY0WfzzO2/QkZ7CeLFvQVhdM\nCs2V0gfnKnlFHV9GG8uFV0IIRz05jzY3zlCLBElGCac=\n-----END RSA PRIVATE KEY-----\n"

  val modulusHex = "ac827c2247d996d2863a81e48f3ade9da3abf0af82da7caace38d460912614ab8188a63a97b8442b9c680f69b6a2b254fc1bbe61312ed567f5d2ff53e55079e2936ae8780f2c27c24147b729b1a483e9003b8564192ff104f88cddf245b66b17ad9340700e50f75ddae8627ca6d39123409ee4e4a19d8200b2bbd2a67971e8cb"
end
