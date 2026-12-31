"""Generate harmless AV qualification messages. Never install a fixture database."""

from email.message import EmailMessage
from email.policy import SMTP
import io
import zipfile

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def message(attachment=None, filename="fixture.txt"):
    mail = EmailMessage(policy=SMTP)
    mail["From"] = "sender@example.org"
    mail["To"] = "recipient@example.org"
    mail["Subject"] = "ClamAV scanner qualification"
    mail.set_content("This is a harmless qualification message.")
    if attachment is not None:
        mail.add_attachment(attachment, maintype="application", subtype="octet-stream", filename=filename)
    return mail.as_bytes()


def limited_archive():
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as container:
        for index in range(6):
            container.writestr(f"fixture-{index}.txt", bytes([ord("A") + index]) * (9 * 1024 * 1024))
    return archive.getvalue()


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser()
    parser.add_argument("fixture", choices=["clean", "eicar", "expansion"])
    fixture = parser.parse_args().fixture
    if fixture == "eicar":
        sys.stdout.buffer.write(message(EICAR))
    elif fixture == "expansion":
        sys.stdout.buffer.write(message(limited_archive(), "fixture.zip"))
    else:
        sys.stdout.buffer.write(message())
