"""The code mail, sent through the operator's SMTP relay."""

import ipaddress
import smtplib
import ssl
from email.message import EmailMessage


class MailUnavailable(Exception):
    """The relay did not accept the mail."""


def _loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class SMTPRelay:
    """Submits mail to one relay. STARTTLS is required except to a loopback
    address; the relay's certificate is checked against the system trust or
    ca_file. A username and password, when given, authenticate after TLS."""

    def __init__(
        self, *, host, port, sender, username=None, password=None, ca_file=None
    ):
        self.host = host
        self.port = port
        self.sender = sender
        self.username = username
        self.password = password
        self.ca_file = ca_file

    def send(self, *, to, issuer, code, fingerprint):
        message = EmailMessage()
        message["From"] = self.sender
        message["To"] = to
        message["Subject"] = "Your verification code"
        message.set_content(
            f"Your code for {issuer} is {code}\n\n"
            f"It confirms this address for the key with fingerprint {fingerprint}.\n"
            "Enter it only in your own terminal, and only if that fingerprint is the\n"
            "one your client shows. If you did not ask for it, ignore this mail.\n"
        )
        try:
            with smtplib.SMTP(self.host, self.port, timeout=30) as smtp:
                if not _loopback(self.host):
                    smtp.starttls(
                        context=ssl.create_default_context(cafile=self.ca_file)
                    )
                if self.username is not None:
                    smtp.login(self.username, self.password)
                smtp.send_message(message)
        except (OSError, smtplib.SMTPException) as error:
            raise MailUnavailable(type(error).__name__) from error
