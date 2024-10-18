package ch.ethz.netsec.acme_client;

import org.junit.jupiter.api.Test;

public class CertificateChainTest {
    
    /*@Test
    public void testSplitAndClean() throws Exception {
        String[] intAndActual = new CertificateChain(doublePem).splitAndClean();
        for (String c: intAndActual)
            System.out.println("YOYOYOYOYO            \"" + c + "\"");
    }*/

    private static final String doublePem =
            "-----BEGIN CERTIFICATE-----\n" + //
            "MIIDSTCCAjGgAwIBAgIIBkl/lMyB9+MwDQYJKoZIhvcNAQELBQAwKDEmMCQGA1UE\n" + //
            "AxMdUGViYmxlIEludGVybWVkaWF0ZSBDQSA0MjY1ODYwHhcNMjQxMDE3MjEzNTUw\n" + //
            "WhcNMjkxMDE3MjEzNTQ5WjAAMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC\n" + //
            "AQEAtlZgBlAF3m1KWMMoopBic9Xoc9kIR3SMd8seB3NVdgzPTxIRs/mVzHN+R9wO\n" + //
            "sqLP0LD3Uba9s24iq5ED3l1uY0mS3E848Yj7WTO8qRFuScPVxxHDNVJ55nVWsryv\n" + //
            "3gw/VJKtgrQSk05peTnNFZaREaKqxZNFXiJoJ7CZrcJr1PO6X848z9tRM0Hfo+iU\n" + //
            "AIdRFZ5R+8CdAv60SJmYtRg9dvrXtkRly7NjrUbISxk69RJ/GUpf+gngO/DsU5Yn\n" + //
            "P82TzPUc+iRx/kXan1kQgvImR42XWOyQYqXkiuYEf1BSymCbK+QS6nzXZZZUYgMb\n" + //
            "aOiqh5DH4KS3uPq5rH9Odzlv1wIDAQABo4GeMIGbMA4GA1UdDwEB/wQEAwIFoDAd\n" + //
            "BgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwDAYDVR0TAQH/BAIwADAdBgNV\n" + //
            "HQ4EFgQU2MLDh3IjSdqpndNdaLLG/4dJAXMwHwYDVR0jBBgwFoAU26kZvIyr6V2W\n" + //
            "GDIghMUIHw/RvCYwHAYDVR0RAQH/BBIwEIIOc3lzc2VjLmV0aHouY2gwDQYJKoZI\n" + //
            "hvcNAQELBQADggEBADjz0HJBlB9viiG4vw702nM+jW6AToip4DCq6QsweJ0lmE3r\n" + //
            "M8c0GrIM8D2oupQMHC7ErpjNdHVWZ7OISQ0vvH/qG2QBOnol2gdbozZp2M7mdzFo\n" + //
            "k0lY+kWQH3NpGmDU4Gdh2MK9K/XaOqU0U/Zfn51QC9VF5m7zGz+LPou/N3m/JRpZ\n" + //
            "Hp9/l6ImnOt5+PCzKvzLXgixq/HATEIH/KSadUIvL14Ft+TuiNk79nGbRn4PxRZ0\n" + //
            "O0RuRxsiYBdv5Kw0eoNcGuCXFVVeX0XMmdmi1ajxXZnHxgTnxr84W+MlQhooRzvb\n" + //
            "SJObgqv1mHjO2+vho34JWlGipDOBJ9/07CTVIgs=\n" + //
            "-----END CERTIFICATE-----\n" + //
            "-----BEGIN CERTIFICATE-----\n" + //
            "MIIDUDCCAjigAwIBAgIIXno4byYOiX0wDQYJKoZIhvcNAQELBQAwIDEeMBwGA1UE\n" + //
            "AxMVUGViYmxlIFJvb3QgQ0EgMzM2NTdhMCAXDTI0MTAxNzE4MDkzN1oYDzIwNTQx\n" + //
            "MDE3MTgwOTM3WjAoMSYwJAYDVQQDEx1QZWJibGUgSW50ZXJtZWRpYXRlIENBIDQy\n" + //
            "NjU4NjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM776x8FUiQqqdfD\n" + //
            "/LKy7qD/27wI5mfHuhd00AmrNUEQJLBMSBtwZxm3YSD6y4bszUljIZeIupQRDQgu\n" + //
            "0FrzVL/HHYVB+Bt+eCW37I0Z7kH/nVhcVb7OwfYmXtmMZ0xJTXYfFjSn0saG9Uvp\n" + //
            "jJlMZwHKhwO72NPGoejYZ0/XhV9hRMRjhkntLkPikXy/+WddjJ+2u9M47zS7pqaT\n" + //
            "vT+Kb5/rKaGko4+XiBHas0RVBni78N0ucljPAgx6TwXxbqVDhJGvZ89upgY7XJ5Y\n" + //
            "IissLu0WJJKrljKV1dpuyexeKXjNMEGTeR/jm4zBpU8VuUb8LxMauQr/q7sHtliV\n" + //
            "ba+ADc8CAwEAAaOBgzCBgDAOBgNVHQ8BAf8EBAMCAoQwHQYDVR0lBBYwFAYIKwYB\n" + //
            "BQUHAwEGCCsGAQUFBwMCMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFNupGbyM\n" + //
            "q+ldlhgyIITFCB8P0bwmMB8GA1UdIwQYMBaAFJCum14aaiQt+fnzOuz5WQM8ytn0\n" + //
            "MA0GCSqGSIb3DQEBCwUAA4IBAQCSmV8ANK3uA0YYar9uqnoQ5bCrqGo7jH29LX+i\n" + //
            "EpWCrSAUzZTqyhIuwrOxLu9ri2v7iol20swK8w09rXHfCE1IBq0nm7TyHUBhwK2g\n" + //
            "UkKIA2LnsEnbUV2t1XjoPsjytEeB/QLv8M1oAdEVBHp5grCiRL+9P4jXIKP+j2iT\n" + //
            "se28r2LvPddwXB78klKhDvIhYv5OTfb2X23N5uxnyxieygCAuJHjOuFBeK/VTGQg\n" + //
            "qB/VHXl2349W1s3MprSAkbz4ISwm7s7ReqcRU5r0AHm5S+SpeuXEwJZQ/IQy7OC1\n" + //
            "1yhfvmAQYvp+LJRePmFscV6rejE5L3P1rHgerR2bWgX0z1eZ\n" + //
            "-----END CERTIFICATE-----";

}
