package al.gjyshja.meson;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.security.GeneralSecurityException;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** Android 4.1 to 4.4 can speak TLS 1.2, which GitHub requires, but leaves it switched off. */
final class Tls12 extends SSLSocketFactory {
    private final SSLSocketFactory real;

    Tls12() throws IOException {
        try {
            SSLContext context = SSLContext.getInstance("TLSv1.2");
            context.init(null, null, null);   // the phone's normal certificate checks
            real = context.getSocketFactory();
        } catch (GeneralSecurityException e) {
            throw new IOException("no TLS 1.2: " + e);
        }
    }

    private static Socket on(Socket s) {
        ((SSLSocket) s).setEnabledProtocols(new String[]{"TLSv1.2"});
        return s;
    }

    @Override public String[] getDefaultCipherSuites() { return real.getDefaultCipherSuites(); }
    @Override public String[] getSupportedCipherSuites() { return real.getSupportedCipherSuites(); }
    @Override public Socket createSocket() throws IOException { return on(real.createSocket()); }
    @Override public Socket createSocket(Socket s, String host, int port, boolean close)
            throws IOException { return on(real.createSocket(s, host, port, close)); }
    @Override public Socket createSocket(String host, int port) throws IOException {
        return on(real.createSocket(host, port)); }
    @Override public Socket createSocket(String host, int port, InetAddress from, int fromPort)
            throws IOException { return on(real.createSocket(host, port, from, fromPort)); }
    @Override public Socket createSocket(InetAddress host, int port) throws IOException {
        return on(real.createSocket(host, port)); }
    @Override public Socket createSocket(InetAddress host, int port, InetAddress from, int fromPort)
            throws IOException { return on(real.createSocket(host, port, from, fromPort)); }
}
