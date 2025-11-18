import java.util.*;

public class source {

    // Modular inverse 
    static int inv(int a, int m) {
        int s1 = 1, s2 = 0;   
        int t1 = 0, t2 = 1;   
        int r1 = a, r2 = m;  

        while (r2 != 0) {
            int q = r1 / r2;

            int r = r1 - q * r2;
            r1 = r2;
            r2 = r;

            int s = s1 - q * s2;
            s1 = s2;
            s2 = s;

            int t = t1 - q * t2;
            t1 = t2;
            t2 = t;
        }

        if (r1 != 1) {
            return -1; // inverse does not exist
        }

        if (s1 < 0) {
            s1 += m;
        }
        return s1;
    }

    // Chinese Remainder Theorem
    static int crt(int[] r, int[] m, int k) {
        int M = 1, res = 0;
        for (int i = 0; i < k; i++) {
            M *= m[i];
        }
        for (int i = 0; i < k; i++) {
            int Mi = M / m[i];
            int invVal = inv(Mi % m[i], m[i]);
            res += r[i] * Mi * invVal;
        }
        return ((res % M) + M) % M;
    }

    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);

        System.out.print("Enter the number of moduli (k): ");
        int k = sc.nextInt();
        int[] m = new int[k];

        System.out.println("Enter " + k + " pairwise coprime moduli:");
        for (int i = 0; i < k; i++) {
            System.out.print("Modulus m" + (i + 1) + ": ");
            m[i] = sc.nextInt();
        }

        while (true) {
            System.out.println("\nChoose operation:");
            System.out.println("1. Addition (A + B)");
            System.out.println("2. Subtraction (A - B)");
            System.out.println("3. Multiplication (A * B)");
            System.out.println("4. Division (A / B)");
            System.out.println("5. Exit");
            System.out.print("Enter choice: ");
            int ch = sc.nextInt();

            if (ch == 5) {
                break;
            }

            System.out.print("Enter the first number (A): ");
            int A = sc.nextInt();
            System.out.print("Enter the second number (B): ");
            int B = sc.nextInt();

            int[] a = new int[k];
            int[] b = new int[k];
            int[] c = new int[k];
            boolean valid = true;

            for (int i = 0; i < k; i++) {
                a[i] = A % m[i];
                b[i] = B % m[i];

                if (ch == 1) {
                    c[i] = (a[i] + b[i]) % m[i];
                } else if (ch == 2) {
                    c[i] = (a[i] - b[i] + m[i]) % m[i];
                } else if (ch == 3) {
                    c[i] = (a[i] * b[i]) % m[i];
                } else if (ch == 4) {
                    int invB = inv(b[i], m[i]);
                    if (invB == -1) {
                        System.out.println("Division undefined for modulus m" + (i + 1) +
                                           " because gcd(B, m" + (i + 1) + ") ≠ 1 (B mod m" + (i + 1) + " = " + b[i] + ")");
                        valid = false;
                        break;
                    }
                    c[i] = (a[i] * invB) % m[i];
                }
            }

            if (valid) {
                System.out.println("Result tuple (modular form): " + Arrays.toString(c));
                System.out.println("Reconstructed result (integer mod M): " + crt(c, m, k));
            }
        }

        sc.close();
    }
}
