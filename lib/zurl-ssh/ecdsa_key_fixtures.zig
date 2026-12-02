//! ECDSA private key files for the tests of `privatekey.zig`.
//!
//! Every file came from OpenSSH `ssh-keygen`, and the comment on each
//! constant gives the command. The `_public_base64` constants are the
//! second field of the `.pub` file that `ssh-keygen` wrote beside the key.

/// `ssh-keygen -q -t ecdsa -b 256 -N '' -C e256@zurl.test -f plain256`
pub const plain_256 =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
    \\1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQT5Fiiw5UIRfChIl3YVL+QfRZWLVki
    \\WbMH4CXlb1JZD/5mIJsR305wZNhda3xjfQ4nW8j7m1cI8dLi1RvwYzJmAAAAqLgbK4a4Gy
    \\uGAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBPkWKLDlQhF8KEi
    \\XdhUv5B9FlYtWSJZswfgJeVvUlkP/mYgmxHfTnBk2F1rfGN9DidbyPubVwjx0uLVG/BjMm
    \\YAAAAgaMOOlFX/8XP0dmArjplO2TSo4lexKV1pBtrmOvvBhIoAAAAOZTI1NkB6dXJsLnRl
    \\c3QBAg==
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The second field of `plain256.pub`.
pub const plain_256_public_base64 =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBPkWKLDlQhF8KEiXdhUv5B9FlYtWSJZswfgJeVvUlkP/mYgmxHfTnBk2F1rfGN9DidbyPubVwjx0uLVG/BjMmY=";

/// `ssh-keygen -q -t ecdsa -b 256 -N pass -a 2 -C enc256@zurl.test -f enc256`
pub const enc_256 =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAiZ0fabO
    \\sJXqKfNXkj8cqRAAAAAgAAAAEAAABoAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlz
    \\dHAyNTYAAABBBIRp2+ANxBtbK1GakRySJHTa9s+0xaSv/QqeQfNjqeoUA99UWxtCACibqz
    \\Ky1oEphG7l2rV+VKV1+entgmwqlWgAAACw4oytsT9WtD8pPdNAP9oUlsL5c4fEn21sKKj5
    \\yhmW9dcMwbx4kvcdhozYH9oc1VSYB1pWKZo7jaZmeKA9QMyG16iU8UpzstkxcJb8LCilex
    \\/aW27wjhv8RA86ywFxpdQJ6HBm8WUCI+BxWadIqTMng5Bv0/JUayEWNJreiaxjsOOYTiwH
    \\ZsrQc1t4Qb1tQwDR31OQDzBjMVXid6EGypa0JXc6qC13TjAV6/tMMmsvHUg=
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// `plain256` converted with `ssh-keygen -q -p -m PEM -N '' -f pem256`. It holds the key of `plain_256`.
pub const pem_256 =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEIGjDjpRV//Fz9HZgK46ZTtk0qOJXsSldaQba5jr7wYSKoAoGCCqGSM49
    \\AwEHoUQDQgAEE+RYosOVCEXwoSJd2FS/kH0WVi1ZIlmzB+Al5W9SWQ/+ZiCbEd9O
    \\cGTYXWt8Y30OJ1vI+5tXCPHS4tUb8GMyZg==
    \\-----END EC PRIVATE KEY-----
    \\
;

/// `ssh-keygen -q -t ecdsa -b 384 -N '' -C e384@zurl.test -f plain384`
pub const plain_384 =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS
    \\1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQSnd7gLUVCo6rl2qoIQosBZB4onJBbF
    \\b+AA4u6cYKDceiHjDL/i1AvgXxXLntMOXD/67jfuwcmpwWINwGyPwocrJCM8gMDh0iXu5G
    \\M1z79NxrlfZtPtIjuvR6n+FIFoL+QAAADYCl7uoApe7qAAAAATZWNkc2Etc2hhMi1uaXN0
    \\cDM4NAAAAAhuaXN0cDM4NAAAAGEEp3e4C1FQqOq5dqqCEKLAWQeKJyQWxW/gAOLunGCg3H
    \\oh4wy/4tQL4F8Vy57TDlw/+u437sHJqcFiDcBsj8KHKyQjPIDA4dIl7uRjNc+/Tca5X2bT
    \\7SI7r0ep/hSBaC/kAAAAMQCoA18TMIpcQcgGG4yuVMt1065tQKY1OOaQ10S+o2A2FvjZ5K
    \\0+KZr/kxdrNdMB+lIAAAAOZTM4NEB6dXJsLnRlc3QB
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The second field of `plain384.pub`.
pub const plain_384_public_base64 =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBKd3uAtRUKjquXaqghCiwFkHiickFsVv4ADi7pxgoNx6IeMMv+LUC+BfFcue0w5cP/ruN+7ByanBYg3AbI/ChyskIzyAwOHSJe7kYzXPv03GuV9m0+0iO69Hqf4UgWgv5A==";

/// `ssh-keygen -q -t ecdsa -b 384 -N pass -a 2 -C enc384@zurl.test -f enc384`
pub const enc_384 =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDlMDiu2/
    \\712fFKEJJjuJzRAAAAAgAAAAEAAACIAAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlz
    \\dHAzODQAAABhBDEG1c7A3vun0o7u9EG3K6UnLQUGhwlPAwujFgOVDRCQMO3BQYpkyVCbCl
    \\OxME6QCxEIAtZ2TxnAM2BnLi2zbR+6wRNTMS6AfsSnK1JYTQvWnib/yfHpCmuMVbOs4WXn
    \\yAAAAOB5ByXQW2hIrFw6+tanDLpYkX2wDNqt75pnZTXMlTw+0p/LrGawPVQUUx3GRt9mhJ
    \\znHMroJ2xIjgfDgiHEfjznuN6P4SoYa+odRGPbvUX8FWpAp+nIvK4uoqD4dmeeQWIzOFD0
    \\U9WY3jvz4W3SolC8dMT4VspJqfp9yV5eQ8KV0FDH/XISKKAZromEx/lsGm05J0njGSM0TX
    \\8zf5cvRj+oMwDAh1vw2cjHSJtsTsmfP/B4dgNCNUy30i4ASKhIsXCYLhBVO1I6oeuoYyo+
    \\Q25p8ldpmzvQmK6OPGv8jH6sDw==
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// `plain384` converted with `ssh-keygen -q -p -m PEM -N '' -f pem384`. It holds the key of `plain_384`.
pub const pem_384 =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MIGkAgEBBDCoA18TMIpcQcgGG4yuVMt1065tQKY1OOaQ10S+o2A2FvjZ5K0+KZr/
    \\kxdrNdMB+lKgBwYFK4EEACKhZANiAASnd7gLUVCo6rl2qoIQosBZB4onJBbFb+AA
    \\4u6cYKDceiHjDL/i1AvgXxXLntMOXD/67jfuwcmpwWINwGyPwocrJCM8gMDh0iXu
    \\5GM1z79NxrlfZtPtIjuvR6n+FIFoL+Q=
    \\-----END EC PRIVATE KEY-----
    \\
;

/// `ssh-keygen -q -t ecdsa -b 521 -N '' -C e521@zurl.test -f plain521`
pub const plain_521 =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAArAAAABNlY2RzYS
    \\1zaGEyLW5pc3RwNTIxAAAACG5pc3RwNTIxAAAAhQQBf5q4mC0lrF9uElwXKbQNlJGcHXcQ
    \\hva4maLe///Vhu/cvIn0oll8zssvX5YrfBxkrAa5vKEKNW3kb0Au3qLqykUB17MLRVoQiQ
    \\q5Ub8nh5UweNgnIIvytig8uY/kkRWnBWb6Fg5jmRNjjFCzcpKZNZndCILi0DUjcOx1QM2f
    \\iYz7uqQAAAEQ3xbFgd8WxYEAAAATZWNkc2Etc2hhMi1uaXN0cDUyMQAAAAhuaXN0cDUyMQ
    \\AAAIUEAX+auJgtJaxfbhJcFym0DZSRnB13EIb2uJmi3v//1Ybv3LyJ9KJZfM7LL1+WK3wc
    \\ZKwGubyhCjVt5G9ALt6i6spFAdezC0VaEIkKuVG/J4eVMHjYJyCL8rYoPLmP5JEVpwVm+h
    \\YOY5kTY4xQs3KSmTWZ3QiC4tA1I3DsdUDNn4mM+7qkAAAAQgHnLt8+/BTdtfP4sE43zThm
    \\/oCvIevSYyuBchF8q4kn2PIhaY05U7RT7Tjztj85GjtS443tn7k4JucbtJJctw3y2wAAAA
    \\5lNTIxQHp1cmwudGVzdAECAwQ=
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The second field of `plain521.pub`.
pub const plain_521_public_base64 =
    "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAF/mriYLSWsX24SXBcptA2UkZwddxCG9riZot7//9WG79y8ifSiWXzOyy9flit8HGSsBrm8oQo1beRvQC7eourKRQHXswtFWhCJCrlRvyeHlTB42Ccgi/K2KDy5j+SRFacFZvoWDmOZE2OMULNykpk1md0IguLQNSNw7HVAzZ+JjPu6pA==";

/// `ssh-keygen -q -t ecdsa -b 521 -N pass -a 2 -C enc521@zurl.test -f enc521`
pub const enc_521 =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCHcMYrv6
    \\Et6hIIz4+dpFlbAAAAAgAAAAEAAACsAAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlz
    \\dHA1MjEAAACFBAE+XyDOkVXHKrTI18gm2jcg7xhLRyzvcAo6wCWqH+4zw4PwP48PGf6Alq
    \\HJ7yK3dAf4csryJemrsQlmZFVYwkY/eQFcr+LozWrZ2kl9994ZSMmgbhHOkrgQ86vEY0lf
    \\jSE5vF8aKU0U88gDVnfGXTbp3srXAq6cL3HKnV3gLzcBrCh1JQAAARDgtactl36QGbTtk0
    \\1X60/TNPp/37PPR/UWvfajo4WUB8Rt4c/QuYUQtREg77goKcrcHZFvGObm0eqSY69ywrqJ
    \\d4XpYeVX8dSHUROZ+r54cZ6q9a0XUNx+VyzeZdEG9uNA9rtVo9btjl5p2/fw6QcVOLe0u3
    \\TZcjtF3yrUOfYzI3uIVS4/HJ9Mi+Tzk5UjPZ/mGnljlfGZBLbGGYsEVDrGU0BT4cL4COcM
    \\C5tBHH0Fbvg77Ydhd42NLTOWp/FfjJIrz/RaEs0ytCGaV+YFjugmDH6IZ/ZBLQ/mY6sa3y
    \\K+wzcXAKKN84Jji2M92EdNJ66Rj7gEaxEZpF1kWdIeY7m6vZxHxynllj9Z5pNFCkrrCA==
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// `plain521` converted with `ssh-keygen -q -p -m PEM -N '' -f pem521`. It holds the key of `plain_521`.
pub const pem_521 =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MIHcAgEBBEIB5y7fPvwU3bXz+LBON804Zv6AryHr0mMrgXIRfKuJJ9jyIWmNOVO0
    \\U+0487Y/ORo7UuON7Z+5OCbnG7SSXLcN8tugBwYFK4EEACOhgYkDgYYABAF/mriY
    \\LSWsX24SXBcptA2UkZwddxCG9riZot7//9WG79y8ifSiWXzOyy9flit8HGSsBrm8
    \\oQo1beRvQC7eourKRQHXswtFWhCJCrlRvyeHlTB42Ccgi/K2KDy5j+SRFacFZvoW
    \\DmOZE2OMULNykpk1md0IguLQNSNw7HVAzZ+JjPu6pA==
    \\-----END EC PRIVATE KEY-----
    \\
;

/// `ssh-keygen -q -p -m PEM -P '' -N passw -f encpem`, run on a copy of `plain256`.
pub const pem_256_encrypted =
    \\-----BEGIN EC PRIVATE KEY-----
    \\Proc-Type: 4,ENCRYPTED
    \\DEK-Info: AES-128-CBC,9E05F7942FF7D04221BF82F1B7F2D541
    \\
    \\UyvOANhkpoUuj7idpqfUHEzz/zX7PqYKXj0NUBBmNy5nRKSBNpsjtz/qiiVFeK3C
    \\AX2qJG68Bq39NOG4CSwAg0lr6e/wJ0pOLFKYDADvkKqoq1tGgsCcS1VIUG3evQTB
    \\RSdqV9ja0YsRwiCcqssl66UltrXxHTU1GX8bTnykpLo=
    \\-----END EC PRIVATE KEY-----
    \\
;

/// A container with an `ssh-dss` key type and no key, in a PEM wrapper. The body is the output of
/// `printf 'openssh-key-v1\0\0\0\0\4none\0\0\0\4none\0\0\0\0\0\0\0\1\0\0\0\23\0\0\0\7ssh-dss\0\0\0\4abcd\0\0\0\01012345678' | base64 -w70`
pub const dss =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAEwAAAAdzc2gtZH
    \\NzAAAABGFiY2QAAAAIMTIzNDU2Nzg=
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The second field of `enc256.pub`.
pub const enc_256_public_base64 =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBIRp2+ANxBtbK1GakRySJHTa9s+0xaSv/QqeQfNjqeoUA99UWxtCACibqzKy1oEphG7l2rV+VKV1+entgmwqlWg=";

/// The second field of `enc384.pub`.
pub const enc_384_public_base64 =
    "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBDEG1c7A3vun0o7u9EG3K6UnLQUGhwlPAwujFgOVDRCQMO3BQYpkyVCbClOxME6QCxEIAtZ2TxnAM2BnLi2zbR+6wRNTMS6AfsSnK1JYTQvWnib/yfHpCmuMVbOs4WXnyA==";

/// The second field of `enc521.pub`.
pub const enc_521_public_base64 =
    "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAE+XyDOkVXHKrTI18gm2jcg7xhLRyzvcAo6wCWqH+4zw4PwP48PGf6AlqHJ7yK3dAf4csryJemrsQlmZFVYwkY/eQFcr+LozWrZ2kl9994ZSMmgbhHOkrgQ86vEY0lfjSE5vF8aKU0U88gDVnfGXTbp3srXAq6cL3HKnV3gLzcBrCh1JQ==";

/// A P-521 key whose scalar starts with a zero byte. Made by running
/// `ssh-keygen -q -t ecdsa -b 521 -N '' -f k` and then `ssh-keygen -q -p -m PEM -N '' -f k` until the
/// first scalar byte was zero.
pub const pem_521_leading_zero =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MIHcAgEBBEIADIv+zjUPcemBPz/xjlx/kOZV+KxU7amAAbL0RM9wW7jY+prTnBsL
    \\QRGiyYFuri9ZE5xqbEoJfsuXY/o1fAmH+UagBwYFK4EEACOhgYkDgYYABAC4lLuF
    \\gkOHOJUjwadtTbukLVH2ocUF/JWfIRV7/TUOXo+6bQEXx5bHbeLFP2t2Db26YII9
    \\K7U/F5Qvn97+hzH5MwAaIpxccg1lsfmZseHWxgy8FZJmgYY5lbRubIdtB1WYMwah
    \\gxRnT4s8nB/kkwtLr4/mP1xNMsKtAOIILp6ZiYWzFQ==
    \\-----END EC PRIVATE KEY-----
    \\
;
