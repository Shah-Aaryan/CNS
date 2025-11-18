import java.util.Scanner;

public class Exp1A {

    // 1. Basic Euclidean Algorithm
    public static int basicEuclideanGCD(int a, int b) {
        System.out.println("\nBasic Euclidean Algorithm (GCD)");
        System.out.println("q\t r1\t r2\t r");

        int r1 = a;
        int r2 = b;

        while (r2 != 0) {
            int q = r1 / r2;
            int r = r1 % r2;
            System.out.println(q + "\t " + r1 + "\t " + r2 + "\t " + r);
            r1 = r2;
            r2 = r;
        }

        System.out.println("GCD(" + a + ", " + b + ") = " + r1);
        return r1;
    }

    // 2. Extended Euclidean Algorithm
    public static void extendedEuclidean(int a, int b) {
        System.out.println("\nExtended Euclidean Algorithm (GCD and s, t)");
        System.out.println("q\t r1\t r2\t r\t s1\t s2\t s\t t1\t t2\t t");

        int r1 = a, r2 = b;
        int s1 = 1, s2 = 0;
        int t1 = 0, t2 = 1;

        while (r2 != 0) {
            int q = r1 / r2;
            int r = r1 % r2;
            int s = s1 - s2 * q;
            int t = t1 - t2 * q;

            System.out.println(q + "\t " + r1 + "\t " + r2 + "\t " + r + "\t " +
                    s1 + "\t " + s2 + "\t " + s + "\t " + t1 + "\t " + t2 + "\t " + t);

            r1 = r2;
            r2 = r;
            s1 = s2;
            s2 = s;
            t1 = t2;
            t2 = t;
        }

        System.out.println("GCD(" + a + ", " + b + ") = " + r1 + ", s = " + s1 + ", t = " + t1);
    }

    // 3. Multiplicative Inverse using Extended Euclidean Algorithm
    public static void multiplicativeInverse(int a, int m) {
        System.out.println("\nMultiplicative Inverse using Extended Euclidean Algorithm");
        System.out.println("q\t r1\t r2\t r\t t1\t t2\t t");

        int r1 = m, r2 = a;
        int t1 = 0, t2 = 1;

        while (r2 != 0) {
            int q = r1 / r2;
            int r = r1 % r2;
            int t = t1 - t2 * q;

            System.out.println(q + "\t " + r1 + "\t " + r2 + "\t " + r + "\t " +
                    t1 + "\t " + t2 + "\t " + t);

            r1 = r2;
            r2 = r;
            t1 = t2;
            t2 = t;
        }

        if (r1 != 1) {
            System.out.println("No Multiplicative Inverse exists for a = " + a + " mod m = " + m);
        } else {
            int inverse = (t1 + m) % m;
            System.out.println("Multiplicative Inverse of " + a + " mod " + m + " = " + inverse);
        }
    }

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        while (true) {
            System.out.println("\n===== Euclidean Algorithm Menu =====");
            System.out.println("1. Basic Euclidean Algorithm for GCD");
            System.out.println("2. Extended Euclidean Algorithm for GCD and (s, t)");
            System.out.println("3. Multiplicative Inverse using Euclidean Algorithm");
            System.out.println("4. Quit");
            System.out.print("Enter your choice (1-4): ");

            int choice = scanner.nextInt();

            if (choice == 1) {
                System.out.print("Enter a: ");
                int a = scanner.nextInt();
                System.out.print("Enter b: ");
                int b = scanner.nextInt();
                basicEuclideanGCD(a, b);

            } else if (choice == 2) {
                System.out.print("Enter a: ");
                int a = scanner.nextInt();
                System.out.print("Enter b: ");
                int b = scanner.nextInt();
                extendedEuclidean(a, b);

            } else if (choice == 3) {
                System.out.print("Enter a (number): ");
                int a = scanner.nextInt();
                System.out.print("Enter m (modulus): ");
                int m = scanner.nextInt();
                multiplicativeInverse(a, m);

            } else if (choice == 4) {
                System.out.println("Exiting program. Goodbye!");
                break;
            } else {
                System.out.println("Invalid choice! Please select between 1 and 4.");
            }
        }

        scanner.close();
    }
}
