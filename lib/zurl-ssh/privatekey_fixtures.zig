//! RSA private key files for the tests of `privatekey.zig`.
//!
//! Every file came from OpenSSH 10.6 `ssh-keygen`, and the comment on each
//! constant gives the command. The `_public_base64` constants are the
//! second field of the `.pub` file that `ssh-keygen` wrote beside the key.

/// `ssh-keygen -t rsa -b 2048 -N "" -C rsa2048@zurl.test`
pub const rsa_2048 =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
    \\NhAAAAAwEAAQAAAQEAzAP/ZTnvaKI+OJQohQkDJIUUIDgr9DqD4NHi2ByJQiuqZG3MgmGQ
    \\4t2H+G3/EnXYcQCS+mXNPmgV9pcHNLvAm03Hrz+EriQnUGZp7dxcnkMClmxCccpoq3RiIf
    \\d21nAqcFrHVLrLxZ3bMJjC0T68fsuXpCbQFPzVsA/NjjdmzsDLkD17B0BwkGUlOtQZvkl5
    \\m2PWbYZkluIF/GJCk5mkyHOdjsGfEYWVDuT9UGaEtJzLYy/bYfEEaUHljt6Vwihi4Mi6hX
    \\pbfJNJw8tWgcK+7Y66cOHPIa9y22feadsR51z0CD3UMwGApH/UehzwGN+nQlPivMV3eak4
    \\H3i+WV4yawAAA8jKwLmKysC5igAAAAdzc2gtcnNhAAABAQDMA/9lOe9ooj44lCiFCQMkhR
    \\QgOCv0OoPg0eLYHIlCK6pkbcyCYZDi3Yf4bf8SddhxAJL6Zc0+aBX2lwc0u8CbTcevP4Su
    \\JCdQZmnt3FyeQwKWbEJxymirdGIh93bWcCpwWsdUusvFndswmMLRPrx+y5ekJtAU/NWwD8
    \\2ON2bOwMuQPXsHQHCQZSU61Bm+SXmbY9ZthmSW4gX8YkKTmaTIc52OwZ8RhZUO5P1QZoS0
    \\nMtjL9th8QRpQeWO3pXCKGLgyLqFelt8k0nDy1aBwr7tjrpw4c8hr3LbZ95p2xHnXPQIPd
    \\QzAYCkf9R6HPAY36dCU+K8xXd5qTgfeL5ZXjJrAAAAAwEAAQAAAQADfkgHvDEOFMUa+T0j
    \\tgP17UoVw9B2MJr5z643hBmSO/wsFw3gPPpwSq8dgQipO20BgQCDRW35FRWB25PV19HUTE
    \\XQiYu54vLst1bgqfFzYPNbjwP+Pc3YAw37xeh6LdZ+26xma4Jkt69n9XL/MTiktSi7Y1IU
    \\d0B+G28qHGcSwDDaXJQpA2UzXZNiZ8DkTSRWrKxKk2sl1NTeI8U6DmG2dmJ2fR9UiJzppQ
    \\/GqIy04vmursOWQH2XsVH8FnT2c8XkL0l5ZqR+ptbL24RrrLRPL8TX4FnPnATcZMepRljj
    \\rsLuBvOgkYs+Vp63Xz9Nzrhhep8ZzDtGa5PODXvFCb5NAAAAgF52/Lc/0Iv5hYPGkoAc4Z
    \\Y/y+MYVm1o7LXpxS275bEqMXlVE6H/12zxlmzXQ3/afcklizvIpMQYq1x0z/Tii8HwT47S
    \\aINqgHmH+plRhvSxDzsCIzMVRBZVphAzSCzD+REkoRiRJ8KpiolglNy8dY7iP5a511UToZ
    \\4XKFtHewnGAAAAgQDyjCzY/91uEbh50Bo3B0fJCh1bomHRUq1DfGiQMPGLQykzbRoTKGzj
    \\M7RM2dl+jPPpqM7nu9j6t/aiToo5QkEZI/dKWbtMETDa8t/8nbIHaKqub/zWnBxEM5x6/R
    \\8TOmr9KWQc02H++LCc7ABh6ujWDKz0PqpNY37bAFNldEFUBwAAAIEA11S5e3QxMMijwOdK
    \\rjHFWvwJnV/ftHp3vx9eaJ/1+5ha+JbukwXkUChhTJFlXDZom/+NaeSCAHMSiCrmDIXRsH
    \\tXlJc+uQsJloq8XnKePLvj7Q8IQAy0a4KTwAh4IG6X3YUvMR1GMs2Q2VbWGV1LrTvPone3
    \\/LrouZlII7xZvX0AAAARcnNhMjA0OEB6dXJsLnRlc3QBAg==
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The `.pub` file of `rsa_2048`.
pub const rsa_2048_public_base64 =
    "AAAAB3NzaC1yc2EAAAADAQABAAABAQDMA/9lOe9ooj44lCiFCQMkhRQgOCv0OoPg0eLYHIlCK6pkbcyCYZDi3Yf4bf8SddhxAJL6Zc0+aBX2lwc0u8CbTcevP4SuJCdQZmnt3FyeQwKWbEJxymirdGIh93bWcCpwWsdUusvFndswmMLRPrx+y5ekJtAU/NWwD82ON2bOwMuQPXsHQHCQZSU61Bm+SXmbY9ZthmSW4gX8YkKTmaTIc52OwZ8RhZUO5P1QZoS0nMtjL9th8QRpQeWO3pXCKGLgyLqFelt8k0nDy1aBwr7tjrpw4c8hr3LbZ95p2xHnXPQIPdQzAYCkf9R6HPAY36dCU+K8xXd5qTgfeL5ZXjJr";

/// `ssh-keygen -t rsa -b 4096 -N "" -C rsa4096@zurl.test`
pub const rsa_4096 =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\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
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The `.pub` file of `rsa_4096`.
pub const rsa_4096_public_base64 =
    "AAAAB3NzaC1yc2EAAAADAQABAAACAQCn3N2Da9y66+wSSa2g/sV4bo+M61Ez9QUDmzVy8UzuxEBQYqaqod6vlFfD4uotis1iGEpFSbygsG56YOK9Cq65JAR3eX0YsCJkafWv8w1eY98EPWbeVFHtHHRsV9Ap6cwFnkID9S5RjfwZsoxGjXHjM9QMckQDDjOs+ZEXzdeLU7qRuViixsCD+ykemCIaZDhwF/FpycnAjuB8duqNVXQo5wAkkGJa10DgtukHm6rQ3u1uqzPI6OCs5OKDUDCm5ec6UV3kl4TWeB8Var7vSevX1kZ3K98X8nQmpWmSKa0clki2Hw8tHqCM9yc/wddj8H3AZXVVTqXa2cAallmIQznDbAtN/srp7URsA2S4xL80vOW9Z8vZQkZ/sP5uwrJf1HJv94pm8zEFBnTOeYrxvDZUk+mnaHq8Wl9qdz94BTnz9UndYfxWj7bEbMOB1pbz6HfphB8vBTQTD+q30HZCk1m1Ub7EA/+Uyuno27nLWsagKxBNCEiQoljbnGV0dvaZq5Hg6NK0IzNBaKua97Jz0XlO8Np8uhXoK6/ILkf3hqHbioWZ1qy9Hv/lFw/wTYVbIwyj4osI2M0P4Gm33mJhzQTVqLuoZsXRlC4hHMnDb2cH85c1KfSlXB0CNay7bQIqW6qvEbDNS+GxU42V8TbZkZoq5AEruZKG2uZK9+5LdaMJmQ==";

/// `ssh-keygen -t rsa -b 2048 -N fixture -C enc@zurl.test`, which gives
/// `aes256-ctr` and `bcrypt`.
pub const rsa_encrypted =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAbdB1ln0
    \\MAivHAGr1q35cWAAAAIAAAAAEAAAEXAAAAB3NzaC1yc2EAAAADAQABAAABAQCt00Fo8B2M
    \\M9D3MjSwP6SKa9OGJnXX2fI5DcJNVAZbhVRvh93wSUDsTT3RZ9tm0O0DkA3JZ2B/SQi5fU
    \\gio8Y/VsxocJT/+DrIahecwSvFzCEG912qthADdLVS88jsvRNf+3TqhsZuwhlLT2gcEIZU
    \\91r30gTsMqzsZvXSHA3y7aZSPKcLXYvEJkCkKa/A8tZI2wz1uF+eNRyMKGVhwLE14r0TPc
    \\hlJiQAXq5QiPuz8P1dNUd3yXdo8QSqqlFHQ3TWdjKs5rRjblueySf02rZB5atlWJcj3Z6u
    \\iSq4jN103dq+WGTRRN6WhGD4MSV+tAnc/icA7pM3aVUtQPKItnY1AAAD0GFkOLUKabxkyk
    \\n5ls9fmefX7L7F1DgbU6FoJdfP2tx12iKEZh30AA/2UvjXJ4qGjxboF82fx0/JhxJjlsm4
    \\diTeSkJ49eBtF7uJcoEPsY1gQbnK4WExXWuLbDIMOhhWixbF5iaJpbY+4Zky7aGKoSuuXh
    \\Flzr0PqDFHYGyY19dlyi0ve7R9tuo/HidPN8T8FYuW5nyc8BBA5oOitznmKatreDUuatWe
    \\qZlP9ocHbc/1ArhfXtuK/kq2YvzZ27H40f/YFFLOjXcBYx4djV40HlN3pWTYS6d6LvObuX
    \\Dd9CbIbhgj3yEXAOcfxntppQfc3k4+BXBYd8OHkjSz1W9KNAegb//SIHsqmCZlETNiEiGx
    \\N0VWhBVhRbqj0CyHNiO0EavT2LHkxldxYPsDLk0jSPth1xVeEtYsMF44kPwQEx+YuWQaVP
    \\UM29bffX98FeA6RcSut/SI0fUSAiv4mqY5/eB13/ksRtg91DmgEqjwIDbqwvqQlYKCrVK/
    \\/YYW7lWRRcQESsHdeGUHbngsyLHM5js6aJW2aOQuuSZbW07InVDFkWBv1bn10sRHLlq00v
    \\MxqwbJFncSHEXpscPvqK+wuiA+f4LKpub5fMuJ5Yx1vpZGBr1uupwCmdtYh3SiRprasDx1
    \\MrRf1ivRHjm8qdctUZ4ttlNnXKaNywPEJsgvuDKL+TkDH2VcnwPK+G5NuBys4oBwDDA6LG
    \\CKtza2gqlnKXlIKqOHOKmTrJ4JVzu+JRc+jIB33puylZkwxw/vp31y7SlEh8GzLzMEYKj/
    \\ctRCqmDsjsdNo26xBMes1r9DYI26ygC3Bzr8cCgcPSiDWSQXWI1/YZEmSCcgj7QrxV/6hg
    \\vC0oGWnqX2iLE1bxmc8lWTESnSoyYK2Mg5J6YVmNUO2H/gNu9VkzeEwalks2WlEv2ydJta
    \\riSJSECwucz0sRrhEJ1hAOa8PFSun4fXkPGhA2gvrOfJjuk283PDLs5xgrXaugtF0EhwdX
    \\/xJoILx3iB+018Bfgh+nciZq2nTOUUbTcQF0y4LBPN9am2GgEhRlyzxwlUx9YChxkAdOMo
    \\GsJ/pBWOcJ1StLWZNBTsiRiELSoPUHVGEeQ+aUsZxqmoVWMHQPapRWnrLcuU3/EVFSqSif
    \\Mic5wVW9knlFVU/vjZoaUuwHZ8j0CLKtrwwoF06/zqVe/ApTm43+a0+7ra2MPH+2VyqdT+
    \\lwM5ShjmpMj1ByKDqVYfLwmYDf5l3/kcY695rAjUbZitzjTcdaMYG3KzzpgQAotJ8C7jWS
    \\MvqZXV/XF9R5GuWFw8uO8NJNTn+l0=
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The passphrase of `rsa_encrypted`.
pub const rsa_encrypted_passphrase = "fixture";

/// The `.pub` file of `rsa_encrypted`.
pub const rsa_encrypted_public_base64 =
    "AAAAB3NzaC1yc2EAAAADAQABAAABAQCt00Fo8B2MM9D3MjSwP6SKa9OGJnXX2fI5DcJNVAZbhVRvh93wSUDsTT3RZ9tm0O0DkA3JZ2B/SQi5fUgio8Y/VsxocJT/+DrIahecwSvFzCEG912qthADdLVS88jsvRNf+3TqhsZuwhlLT2gcEIZU91r30gTsMqzsZvXSHA3y7aZSPKcLXYvEJkCkKa/A8tZI2wz1uF+eNRyMKGVhwLE14r0TPchlJiQAXq5QiPuz8P1dNUd3yXdo8QSqqlFHQ3TWdjKs5rRjblueySf02rZB5atlWJcj3Z6uiSq4jN103dq+WGTRRN6WhGD4MSV+tAnc/icA7pM3aVUtQPKItnY1";

/// `ssh-keygen -t rsa -b 2048 -m PEM -N "" -C pem@zurl.test`, a PKCS#1 file.
pub const rsa_pem =
    \\-----BEGIN RSA PRIVATE KEY-----
    \\MIIEowIBAAKCAQEAzu+Q4fmxUSLTH/hVjcwSjn9mPskMiTpzJAMWYS/oq6+j56ej
    \\Ij7rVdjnZFlBM5zzuO+I9nlw2H0hhLko3+KdobQT6VjXOy+DU5veqFp/r2nWRRDw
    \\VO9j8j3StPAbu+bjx1lY43CKZBR9f0wrfIyW6MbT/19laeYioj/EutgyQZbM1jb5
    \\xuCwOl6qe+g4XlGFLyUa1P7ucvRs1heMYNd5Fawr9hzKxJ1LFe88mm8ilrxjixF0
    \\JNLdxyL3GV/D+CTb60dvx1OFZbUwk8KXB8jDwnkWh3cCmzSG1+TCiude6a410lpg
    \\wLOzdl7cLgGDjT7s3HXORUHpWpr6cbZdLLOeFwIDAQABAoIBAAPeNH4U1byngvzA
    \\/pBk9R/Wv8mCpopWHlrY9+0fISE8ajrlRkZYmLuFD2YvyOk3ENMvHwdEY9iYFi1N
    \\7LaqnLmuDQU6lONVUwYYDsRk1KgpuUiXNXbQ9rRLdYnORyZu/Wj3gZLWwq92NpZP
    \\jSyJ0DRPqxzF4rZlB9ayjHHVorLZHyKc89kt6Q3jyYYxkUFyqdufVoXM6wuAxOpG
    \\W+WmC0klKgnHXg4pCNl8xYTpIUFcOJ44EZjSCWVpDXhs010z/ycCrsgEQqIBSO4X
    \\nyTaXn2I8RsOjFi2rf89oEEmKT6c6DLXw2ViyUcekwmd9dTrMxAxZOxbfIr+oIdt
    \\Fh5ofCECgYEA8+SIl9Laubgj0qIVk/6oLE+mRbpbWnY0R6cnHPNvBA9r+RuHGZRQ
    \\SKDH1biU7ZmVYaw/kGLcWYVyVCBTmC8/IS2YG13EIBI3aAM+ln+xD+04j231TSzR
    \\TZqSxQrCG1AqXjfQJqZsZk+T14HPpLb1LpzpBQi7qjz0YP9KwowuiccCgYEA2TVf
    \\SrqatSPN4NdLwaCryn+IaklbuK4BDO65pY0va18umyWGDagG/9c+mOUPdkwMDbCz
    \\asgZlHatUV73vC8DVIxmcHp6kjOI33k0H1yEglMtKvCedq6/ca4/fx1rm6CWsJOm
    \\zqftuCs2ZqThh0zF4XvZdRHOkwZrI8fDrfVyyTECgYEAiz/OJTEEJMlX2qkkPM1G
    \\45XOTz1pbyrSCp8LG+J5Xg4YDbCD4Dzn4a+6qPGsRkRMH+oimKN5P7uLXTDfyaIg
    \\HydTEzzj/5OnAsHneDILvBYrFuknBxsxnWdFqS7NSJ7qscSYGZknhvqkZIT/MwIq
    \\1qRL/s3PqBEJTmA0JQO4hn0CgYAwEgfM2g9zF0FxCTTS3WQnpKHkI+gQrzG8Uvjz
    \\EpP0B1ShMWTBkPY7mL9Zxxfs7leckAalEzPWD427/HCHTUBHbesd6X1G7fDUxFYs
    \\uqT40r+kSSxIx9PGrPGQiEpQXvH6kjLQeYm6wJWBkev3rZ39kRNHPXGiSEFd4dAE
    \\p9WHgQKBgDIooXc5OGr9SVMIJRQfn/lHQrFMxk8giptlM1buwIPhJK4ToghFldJu
    \\nw3pnqH4cwqu2oFZ/0r4Gb4PNAxfb2F7zOrEzZGhw7ciphZg+DhTSORJXC2HuKUG
    \\nAOdu0lSgCQQX4lW2WyulXObNOK1m2842zUkvd6dvA3oXbpPWmwD
    \\-----END RSA PRIVATE KEY-----
    \\
;

/// `rsa_pem` after `ssh-keygen -p -m RFC4716 -N "" -P ""` on a copy, so the
/// same key in the `openssh-key-v1` form.
pub const rsa_pem_openssh =
    \\-----BEGIN OPENSSH PRIVATE KEY-----
    \\b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
    \\NhAAAAAwEAAQAAAQEAzu+Q4fmxUSLTH/hVjcwSjn9mPskMiTpzJAMWYS/oq6+j56ejIj7r
    \\VdjnZFlBM5zzuO+I9nlw2H0hhLko3+KdobQT6VjXOy+DU5veqFp/r2nWRRDwVO9j8j3StP
    \\Abu+bjx1lY43CKZBR9f0wrfIyW6MbT/19laeYioj/EutgyQZbM1jb5xuCwOl6qe+g4XlGF
    \\LyUa1P7ucvRs1heMYNd5Fawr9hzKxJ1LFe88mm8ilrxjixF0JNLdxyL3GV/D+CTb60dvx1
    \\OFZbUwk8KXB8jDwnkWh3cCmzSG1+TCiude6a410lpgwLOzdl7cLgGDjT7s3HXORUHpWpr6
    \\cbZdLLOeFwAAA7gFl6KQBZeikAAAAAdzc2gtcnNhAAABAQDO75Dh+bFRItMf+FWNzBKOf2
    \\Y+yQyJOnMkAxZhL+irr6Pnp6MiPutV2OdkWUEznPO474j2eXDYfSGEuSjf4p2htBPpWNc7
    \\L4NTm96oWn+vadZFEPBU72PyPdK08Bu75uPHWVjjcIpkFH1/TCt8jJboxtP/X2Vp5iKiP8
    \\S62DJBlszWNvnG4LA6Xqp76DheUYUvJRrU/u5y9GzWF4xg13kVrCv2HMrEnUsV7zyabyKW
    \\vGOLEXQk0t3HIvcZX8P4JNvrR2/HU4VltTCTwpcHyMPCeRaHdwKbNIbX5MKK517prjXSWm
    \\DAs7N2XtwuAYONPuzcdc5FQelamvpxtl0ss54XAAAAAwEAAQAAAQAD3jR+FNW8p4L8wP6Q
    \\ZPUf1r/JgqaKVh5a2PftHyEhPGo65UZGWJi7hQ9mL8jpNxDTLx8HRGPYmBYtTey2qpy5rg
    \\0FOpTjVVMGGA7EZNSoKblIlzV20Pa0S3WJzkcmbv1o94GS1sKvdjaWT40sidA0T6scxeK2
    \\ZQfWsoxx1aKy2R8inPPZLekN48mGMZFBcqnbn1aFzOsLgMTqRlvlpgtJJSoJx14OKQjZfM
    \\WE6SFBXDieOBGY0gllaQ14bNNdM/8nAq7IBEKiAUjuF58k2l59iPEbDoxYtq3/PaBBJik+
    \\nOgy18NlYslHHpMJnfXU6zMQMWTsW3yK/qCHbRYeaHwhAAAAgDIooXc5OGr9SVMIJRQfn/
    \\lHQrFMxk8giptlM1buwIPhJK4ToghFldJunw3pnqH4cwqu2oFZ/0r4Gb4PNAxfb2F7zOrE
    \\zZGhw7ciphZg+DhTSORJXC2HuKUGnAOdu0lSgCQQX4lW2WyulXObNOK1m2842zUkvd6dvA
    \\3oXbpPWmwDAAAAgQDz5IiX0tq5uCPSohWT/qgsT6ZFultadjRHpycc828ED2v5G4cZlFBI
    \\oMfVuJTtmZVhrD+QYtxZhXJUIFOYLz8hLZgbXcQgEjdoAz6Wf7EP7TiPbfVNLNFNmpLFCs
    \\IbUCpeN9AmpmxmT5PXgc+ktvUunOkFCLuqPPRg/0rCjC6JxwAAAIEA2TVfSrqatSPN4NdL
    \\waCryn+IaklbuK4BDO65pY0va18umyWGDagG/9c+mOUPdkwMDbCzasgZlHatUV73vC8DVI
    \\xmcHp6kjOI33k0H1yEglMtKvCedq6/ca4/fx1rm6CWsJOmzqftuCs2ZqThh0zF4XvZdRHO
    \\kwZrI8fDrfVyyTEAAAAAAQID
    \\-----END OPENSSH PRIVATE KEY-----
    \\
;

/// The `.pub` file of `rsa_pem`.
pub const rsa_pem_public_base64 =
    "AAAAB3NzaC1yc2EAAAADAQABAAABAQDO75Dh+bFRItMf+FWNzBKOf2Y+yQyJOnMkAxZhL+irr6Pnp6MiPutV2OdkWUEznPO474j2eXDYfSGEuSjf4p2htBPpWNc7L4NTm96oWn+vadZFEPBU72PyPdK08Bu75uPHWVjjcIpkFH1/TCt8jJboxtP/X2Vp5iKiP8S62DJBlszWNvnG4LA6Xqp76DheUYUvJRrU/u5y9GzWF4xg13kVrCv2HMrEnUsV7zyabyKWvGOLEXQk0t3HIvcZX8P4JNvrR2/HU4VltTCTwpcHyMPCeRaHdwKbNIbX5MKK517prjXSWmDAs7N2XtwuAYONPuzcdc5FQelamvpxtl0ss54X";

/// `ssh-keygen -t rsa -b 2048 -m PEM -N fixture -C pemenc@zurl.test`, which
/// gives `Proc-Type: 4,ENCRYPTED`.
pub const rsa_pem_encrypted =
    \\-----BEGIN RSA PRIVATE KEY-----
    \\Proc-Type: 4,ENCRYPTED
    \\DEK-Info: AES-128-CBC,08ADDCC83079F2409685EF8681530F6E
    \\
    \\++hARLRZF86Ss2RA7sM6JL7gIYQ1MU5omy281MPcHd1+PCjkk4Rytwga8qVZUKyj
    \\/43cimq7CexUDB/deFVizcdAiyt8kcCvdu2x0h2AsgxAUbrWdWoWsvKliCwzKi0d
    \\NKOs50deO/PGPK6+fsNzWD9n7xlrexipAUzCS/l2RjrxiRfTXNTT2Wopq2btukkr
    \\0FzZG1qdG5Q5JHpzrDN1hCKLYPj00EyhPPa9F8mstQ+dBJ21jEOZuX2TEiBzL3Ht
    \\+11gEU01F4xRX8rWLuhWz7WTltisuBNc+20UqELagiYhP7EoNK0jK9CoM3ATqJvC
    \\OKmQI3YIO/T2SN/mTQumx5DxM4jPMqNy3wAhGxTkhz+lb6Hi+9ke2bxeOZU88eVC
    \\0c1mGAVnuQIaTFFf3PiiON8ZyDvoTUbkmIIN2Br+Wapngxhh0gOLKYoC8nFWJJpf
    \\cW8TLwFSzmSqr0wk+1DF+GW2Vuf6JiPLsSUa7qyWTo2IFHm39lgxRn8IaPF2wtW+
    \\UBp26ErARZV21rabhK3SNHwCAB9LdGe0034VZ/egZRI0B56Y6Cwbh2TskIHAyBZ/
    \\0tJgYpaQEeeU95+Tq1/l6r99wdT1VdoEtE7153YmG2Bi8wo5MfWwsCqEJDuXU+WA
    \\Xo+DZFhlRpGDa7ozJTVW5Tv+rpCXVZ8HUli6oh52aSw6pyR2Q0+JylDfR6YOEqHH
    \\ozwVyc7taJR+n9/h8flMvXA7ZwEUZMjlcGw1PUIIw76aJzYSCs+BpruY/zRrqwVr
    \\Aj/jCsBZMG16IyVhnOxy9pPaQLsFEQIsrZUCzcEceeHGmpFaKyyex7skX5V8wwRn
    \\4AvH0OBmoAwnzqM8ooqFJ4f+WsQ8eKwf7fWVnkmLU7q8RMhkrGLBVVsnu1wgrzFL
    \\TvoDPnOyWe2hKKiiOQ79FyBxNefpHLEV7JSHVC4sBhh95QabJpSRqhFnUIEgH3fO
    \\Oq9cK0rJCa3308r6HijxLxnDxi3swh3t7V0GxRJVVYMYGJkU4stuFY1Cb7nhtHYc
    \\7BU1BlvkxOKJbXfmVIbl7TLREAn866UCQXw0iw6iV/mSBBXrP+isbxuAMyZFFGeR
    \\LdHC7ga8erYk29Xm2qPAvF5aFn6oHtxt7adYJ09Xx0lBqh/AulBoWlj8XtThWBfe
    \\DJAvsi3B/fCTL+VGpdZvdtCpeOkJAKt/EGYmCG+B8uIh3VPl2moymfyLuYcLVL/W
    \\Zu3ecS9Ho/aRkPSie66/9ukubzG6mV4ecuY21fEeoYeBzpW+EgPQNNKiyOStnWRf
    \\/1XIboeWZ07fgLb7tkeJZV4canXTsQa3ZEud5uZxTxxlywxoxwL/0+jxv8gj80wB
    \\n3F24CMtra0Dn5sPpUeHPz3zl8UEixhwdEETyr3UKRPoOEO0RA/NDZwRF/5/7Scp
    \\S75iEGsZces+x4kMc+TO3DI7AjC/S0A9KRFjlOtfhJoUJM7VUMR5u32yNcIrc0YN
    \\orUCRGxqLdyFqPy4MSMFgZzjzdXdC7xNzropE2MTZEpT6ohHtCM9n+pocRPoeka/
    \\TkYZCsKJ82kMmpJUDcg2YlPvAtrn554/9JBC7FyguCLIRAHSboypIbZQw7kr6+uK
    \\-----END RSA PRIVATE KEY-----
    \\
;
