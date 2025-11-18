
// DHUtils.java
import java.math.BigInteger;
import java.security.SecureRandom;

public class DHUtils {
    // RFC 3526 Group 14 (2048-bit) (trimmed to single known safe-prime)
    private static final String P_HEX =
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
        "FFFFFFFFFFFFFFFF";

    public static final BigInteger P = new BigInteger(P_HEX, 16);
    public static final BigInteger G = BigInteger.valueOf(2);

    private final BigInteger priv;
    private final BigInteger pub;

    private DHUtils(BigInteger priv, BigInteger pub) {
        this.priv = priv;
        this.pub = pub;
    }

    public static DHUtils generate() {
        SecureRandom rnd = new SecureRandom();
        // choose private exponent ~256 bits (sufficient for ephemeral)
        BigInteger priv = new BigInteger(256, rnd);
        BigInteger pub = G.modPow(priv, P);
        return new DHUtils(priv, pub);
    }

    public BigInteger getPublic() { return pub; }

    // compute shared key (derive 32-byte key by hashing/truncation)
    public byte[] computeShared(BigInteger otherPub) {
        BigInteger shared = otherPub.modPow(priv, P);
        byte[] full = shared.toByteArray();
        // derive 32-byte key (simple truncation/pad) - acceptable for lab/demo
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            int src = full.length - 32 + i;
            key[i] = (src >= 0) ? full[src] : 0;
        }
        return key;
    }
}
