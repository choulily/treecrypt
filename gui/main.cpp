#include <QApplication>
#include <QCommandLineParser>
#include <QIcon>
#include <QTimer>

#include <cstdio>

#include "mainwindow.h"
#include "treecrypt/treecrypt.h"

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName("TreeCrypt");
    QApplication::setOrganizationName("TreeCrypt");
    QApplication::setApplicationVersion(treecrypt::versionString());

    QCommandLineParser parser;
    parser.setApplicationDescription(
        "Linux GUI for browsing an encrypted TreeCrypt tree and decrypting selected files.");
    parser.addHelpOption();
    parser.addVersionOption();
    parser.addPositionalArgument("vault", "Encrypted tree root, .treecrypt folder, or treecrypt.db", "[vault]");
    QCommandLineOption smoke(
        "smoke-test", "Create the main window and exit immediately (for packaging tests).");
    parser.addOption(smoke);
    QCommandLineOption keyfile(
        "keyfile", "Raw key file to unlock the optional vault automatically.", "file");
    parser.addOption(keyfile);
    QCommandLineOption passfile(
        "passphrase-file", "Read the unlock passphrase from this mode-0600 file.", "file");
    parser.addOption(passfile);
    parser.process(app);

    MainWindow window;
    if (parser.isSet(keyfile)) window.setAutoUnlockKeyFile(parser.value(keyfile));
    if (parser.isSet(passfile)) window.setAutoUnlockPassphraseFile(parser.value(passfile));
    window.show();
    const QStringList positional = parser.positionalArguments();
    const bool smoke_test = parser.isSet(smoke);
    if (!positional.isEmpty()) {
        const QString path = positional.first();
        QTimer::singleShot(0, &window, [&window, path]() { window.openVaultPath(path); });
    }
    if (smoke_test) {
        QTimer::singleShot(0, &app, []() { QApplication::quit(); });
    }
    return app.exec();
}
