#include "mainwindow.h"

#include <algorithm>
#include <climits>
#include <fstream>
#include <set>
#include <string>
#include <vector>

#include <QApplication>
#include <QCheckBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenuBar>
#include <QMessageBox>
#include <QProgressDialog>
#include <QPushButton>
#include <QStatusBar>
#include <QSize>
#include <QStyle>
#include <QTimer>
#include <QToolBar>
#include <QTreeWidget>
#include <QVBoxLayout>

#include "util.h"

namespace {
enum ItemRole {
    RoleType = Qt::UserRole,
    RolePath,
};

class UnlockDialog : public QDialog {
public:
    UnlockDialog(treecrypt::Vault& vault, QWidget* parent = nullptr)
        : QDialog(parent), vault_(vault) {
        setWindowTitle("Unlock vault");
        setModal(true);
        auto* layout = new QVBoxLayout(this);
        auto* intro = new QLabel(
            "The lookup database is encrypted with your master key.\n"
            "Provide the passphrase or the raw key file used when the vault was created.",
            this);
        intro->setWordWrap(true);
        layout->addWidget(intro);

        auto* form = new QFormLayout();
        passphrase_ = new QLineEdit(this);
        passphrase_->setEchoMode(QLineEdit::Password);
        passphrase_->setPlaceholderText("vault passphrase");
        form->addRow("Passphrase:", passphrase_);

        auto* key_row = new QWidget(this);
        auto* key_layout = new QHBoxLayout(key_row);
        key_layout->setContentsMargins(0, 0, 0, 0);
        key_file_ = new QLineEdit(this);
        key_file_->setPlaceholderText("path to 32-byte raw key file");
        auto* browse = new QPushButton("Browse...", this);
        connect(browse, &QPushButton::clicked, this, [this]() {
            const QString file = QFileDialog::getOpenFileName(this, "Choose key file");
            if (!file.isEmpty()) key_file_->setText(file);
        });
        key_layout->addWidget(key_file_);
        key_layout->addWidget(browse);
        form->addRow("Key file:", key_row);

        use_key_ = new QCheckBox("Use key file instead of passphrase", this);
        use_key_->setChecked(vault_.keyMode() == treecrypt::KeyMode::RawKey);
        form->addRow("", use_key_);
        layout->addLayout(form);

        error_ = new QLabel(this);
        error_->setStyleSheet("color: #b00020;");
        error_->setWordWrap(true);
        layout->addWidget(error_);

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
        connect(buttons, &QDialogButtonBox::accepted, this, [this]() {
            if (tryUnlock()) accept();
        });
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        layout->addWidget(buttons);
        if (use_key_->isChecked()) passphrase_->setEnabled(false);
        connect(use_key_, &QCheckBox::toggled, this, [this](bool checked) {
            passphrase_->setEnabled(!checked);
            key_file_->setEnabled(checked);
        });
        key_file_->setEnabled(use_key_->isChecked());
        resize(540, 260);
    }

private:
    treecrypt::Vault& vault_;
    QLineEdit* passphrase_ = nullptr;
    QLineEdit* key_file_ = nullptr;
    QCheckBox* use_key_ = nullptr;
    QLabel* error_ = nullptr;

    bool tryUnlock() {
        error_->clear();
        std::string message;
        if (use_key_->isChecked()) {
            const QString path = key_file_->text().trimmed();
            if (path.isEmpty()) {
                error_->setText("Choose a key file.");
                return false;
            }
            auto key = treecrypt::loadKeyFile(
                treecrypt::pathFromUtf8(path.toStdString()), &message);
            if (!key) {
                error_->setText(QString::fromStdString(message));
                return false;
            }
            if (!vault_.unlockWithKey(*key, &message)) {
                error_->setText(QString::fromStdString(message));
                return false;
            }
            key_file_->clear();
            return true;
        }
        const QString pass = passphrase_->text();
        if (pass.isEmpty()) {
            error_->setText("Enter the vault passphrase.");
            return false;
        }
        if (!vault_.unlock(pass.toStdString(), &message)) {
            error_->setText(QString::fromStdString(message));
            passphrase_->clear();
            return false;
        }
        passphrase_->clear();
        return true;
    }
};

QString formatSize(std::uint64_t bytes) {
    return QString::fromStdString(treecrypt::formatBytes(bytes));
}

QString typeOf(QTreeWidgetItem* item) {
    return item->data(0, RoleType).toString();
}

QString pathOf(QTreeWidgetItem* item) {
    return item->data(0, RolePath).toString();
}

} // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    buildUi();
}

MainWindow::~MainWindow() = default;

void MainWindow::buildUi() {
    setWindowTitle("TreeCrypt vault lookup");
    resize(1100, 720);

    auto* central = new QWidget(this);
    auto* layout = new QVBoxLayout(central);
    layout->setContentsMargins(10, 10, 10, 10);

    auto* toolbar = new QToolBar(this);
    toolbar->setIconSize(QSize(18, 18));
    open_button_ = new QPushButton("Open vault...", this);
    decrypt_button_ = new QPushButton("Decrypt selected...", this);
    decrypt_all_button_ = new QPushButton("Decrypt all...", this);
    verify_button_ = new QPushButton("Verify archives", this);
    toolbar->addWidget(open_button_);
    toolbar->addSeparator();
    toolbar->addWidget(decrypt_button_);
    toolbar->addWidget(decrypt_all_button_);
    toolbar->addWidget(verify_button_);
    addToolBar(toolbar);

    auto* search_row = new QHBoxLayout();
    auto* search_label = new QLabel("Search original names:", this);
    search_ = new QLineEdit(this);
    search_->setPlaceholderText("substring of a decrypted directory or file name");
    search_->setClearButtonEnabled(true);
    overwrite_ = new QCheckBox("Overwrite existing output files", this);
    search_row->addWidget(search_label);
    search_row->addWidget(search_, 1);
    search_row->addWidget(overwrite_);
    layout->addLayout(search_row);

    tree_ = new QTreeWidget(this);
    tree_->setColumnCount(4);
    tree_->setHeaderLabels({"Name", "Size", "Part", "Encrypted archive"});
    tree_->header()->setStretchLastSection(true);
    tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    tree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    tree_->header()->setSectionResizeMode(3, QHeaderView::Interactive);
    tree_->setAlternatingRowColors(true);
    tree_->setSelectionMode(QAbstractItemView::ExtendedSelection);
    tree_->setUniformRowHeights(true);
    tree_->setSortingEnabled(false);
    layout->addWidget(tree_, 1);

    auto* info = new QFrame(this);
    auto* info_layout = new QVBoxLayout(info);
    info_layout->setContentsMargins(8, 6, 8, 6);
    db_label_ = new QLabel("No vault open.", info);
    db_label_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    stats_label_ = new QLabel(info);
    status_label_ = new QLabel(info);
    status_label_->setWordWrap(true);
    info_layout->addWidget(db_label_);
    info_layout->addWidget(stats_label_);
    info_layout->addWidget(status_label_);
    layout->addWidget(info);

    setCentralWidget(central);
    statusBar()->showMessage("Open an encrypted tree to browse the decrypted index.", 0);

    auto* file_menu = menuBar()->addMenu("&File");
    auto* open_action = file_menu->addAction("&Open vault...");
    auto* quit_action = file_menu->addAction("&Quit");
    auto* help_menu = menuBar()->addMenu("&Help");
    auto* about_action = help_menu->addAction("&About TreeCrypt");
    connect(open_action, &QAction::triggered, this, &MainWindow::chooseVault);
    connect(quit_action, &QAction::triggered, this, &QWidget::close);
    connect(about_action, &QAction::triggered, this, &MainWindow::showAbout);
    connect(open_button_, &QPushButton::clicked, this, &MainWindow::chooseVault);
    connect(decrypt_button_, &QPushButton::clicked, this, &MainWindow::decryptSelected);
    connect(decrypt_all_button_, &QPushButton::clicked, this, &MainWindow::decryptEverything);
    connect(verify_button_, &QPushButton::clicked, this, &MainWindow::verifyEverything);
    connect(search_, &QLineEdit::textChanged, this, &MainWindow::filterTree);
    connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item, int) {
        if (typeOf(item) == "file") {
            // Double-click selects the file and opens the decrypt destination.
            tree_->clearSelection();
            item->setSelected(true);
            decryptSelected();
        }
    });

    setBusy(false);
    closeVault();
}

void MainWindow::chooseVault() {
    const QString path = QFileDialog::getExistingDirectory(
        this, "Open encrypted tree (contains .treecrypt) or choose its .treecrypt folder",
        current_path_.isEmpty() ? QString() : QFileInfo(current_path_).absolutePath());
    if (!path.isEmpty()) openVaultPath(path);
}

bool MainWindow::openVaultPath(const QString& path) {
    try {
        auto db = treecrypt::databasePathForRoot(treecrypt::pathFromUtf8(path.toStdString()));
        if (!db) {
            showError(
                "No vault found",
                "Choose the encrypted tree root (the folder containing .treecrypt), its "
                ".treecrypt folder, or the treecrypt.db file.");
            return false;
        }
        std::string error;
        auto candidate = treecrypt::Vault::open(*db, &error);
        if (!candidate) {
            showError("Cannot open vault", QString::fromStdString(error));
            return false;
        }
        if (!candidate->isUnlocked() && !auto_key_file_.isEmpty()) {
            auto key = treecrypt::loadKeyFile(
                treecrypt::pathFromUtf8(auto_key_file_.toStdString()), &error);
            if (key) candidate->unlockWithKey(*key, &error);
        }
        if (!candidate->isUnlocked() && !auto_passphrase_file_.isEmpty()) {
            std::ifstream in(treecrypt::pathFromUtf8(auto_passphrase_file_.toStdString()), std::ios::binary);
            std::string line;
            std::getline(in, line);
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            if (!line.empty()) candidate->unlock(line, &error);
        }
        if (!candidate->isUnlocked()) {
            UnlockDialog dialog(*candidate, this);
            if (dialog.exec() != QDialog::Accepted) return false;
        }
        if (!candidate->isUnlocked()) return false;
        closeVault();
        vault_ = std::move(candidate);
        current_path_ = path;
        refreshTree();
        updateInfo();
        setWindowTitle(
            QString("TreeCrypt - %1").arg(QFileInfo(path).fileName().isEmpty() ? path : QFileInfo(path).fileName()));
        statusBar()->showMessage("Vault unlocked. Names are decrypted locally from the authenticated index.", 0);
        return true;
    } catch (const std::exception& ex) {
        showError("Cannot open vault", ex.what());
        return false;
    }
}

void MainWindow::closeVault() {
    vault_.reset();
    current_path_.clear();
    if (tree_) tree_->clear();
    if (db_label_) db_label_->setText("No vault open.");
    if (stats_label_) stats_label_->clear();
    if (status_label_) status_label_->clear();
}

void MainWindow::refreshTree() {
    tree_->clear();
    if (!vault_) return;
    try {
        const auto root = vault_->tree();
        populateItem(nullptr, root);
        tree_->expandToDepth(1);
        const QString needle = search_ ? search_->text() : QString();
        if (!needle.isEmpty()) filterTree(needle);
    } catch (const std::exception& ex) {
        showError("Cannot read index", ex.what());
    }
}

void MainWindow::populateItem(QTreeWidgetItem* parent, const treecrypt::DirNode& node) {
    QTreeWidgetItem* dir_item = parent;
    if (!node.info.rel_path.empty() || parent == nullptr) {
        dir_item = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(tree_);
        dir_item->setText(0, node.info.rel_path.empty() ? "/" : QString::fromStdString(node.info.name) + "/");
        dir_item->setData(0, RoleType, "dir");
        dir_item->setData(0, RolePath, QString::fromStdString(node.info.rel_path));
        dir_item->setIcon(0, style()->standardIcon(QStyle::SP_DirIcon));
        dir_item->setText(3, QString::fromStdString(node.info.encrypted_rel_path));
    }
    for (const auto& file : node.files) {
        auto* item = dir_item ? new QTreeWidgetItem(dir_item) : new QTreeWidgetItem(tree_);
        item->setText(0, QString::fromStdString(file.name));
        item->setText(1, formatSize(file.size));
        item->setText(2, QString::number(file.part));
        item->setText(3, QString::fromStdString(file.archive_rel_path));
        item->setData(0, RoleType, "file");
        item->setData(0, RolePath, QString::fromStdString(file.rel_path));
        item->setIcon(0, style()->standardIcon(QStyle::SP_FileIcon));
        QString tip = QString("Original path: %1\nSize: %2\nPart: %3\nPrimary archive: %4")
                          .arg(QString::fromStdString(file.rel_path), formatSize(file.size))
                          .arg(file.part)
                          .arg(QString::fromStdString(file.archive_rel_path));
        if (!file.sidecar_rel_path.empty()) {
            tip += "\nSidecar: " + QString::fromStdString(file.sidecar_rel_path);
        }
        item->setToolTip(0, tip);
        item->setToolTip(3, tip);
    }
    for (const auto& child : node.children) populateItem(dir_item, child);
}

bool MainWindow::filterItem(QTreeWidgetItem* item, const QString& needle) {
    const QString type = typeOf(item);
    const QString path = pathOf(item);
    if (type == "file") {
        const bool match = needle.isEmpty() || path.contains(needle, Qt::CaseInsensitive);
        item->setHidden(!match);
        return match;
    }
    const bool self_match = needle.isEmpty() || path.contains(needle, Qt::CaseInsensitive);
    bool child_match = false;
    for (int i = 0; i < item->childCount(); ++i) {
        if (filterItem(item->child(i), needle)) child_match = true;
    }
    item->setHidden(!(self_match || child_match));
    if (self_match && !needle.isEmpty()) {
        for (int i = 0; i < item->childCount(); ++i) item->child(i)->setHidden(false);
    }
    if (self_match || child_match) item->setExpanded(true);
    return self_match || child_match;
}

void MainWindow::filterTree(const QString& text) {
    if (!tree_) return;
    const QString needle = text.trimmed();
    for (int i = 0; i < tree_->topLevelItemCount(); ++i) {
        filterItem(tree_->topLevelItem(i), needle);
    }
}

QStringList MainWindow::selectedFiles() const {
    if (!vault_) return {};
    std::set<std::string> paths;
    const auto all_files = vault_->listFiles();
    const auto selected = tree_->selectedItems();
    for (auto* item : selected) {
        if (typeOf(item) == "file") {
            paths.insert(pathOf(item).toStdString());
        } else if (typeOf(item) == "dir") {
            std::string prefix = pathOf(item).toStdString();
            if (!prefix.empty()) prefix.push_back('/');
            for (const auto& file : all_files) {
                if (prefix.empty() || file.rel_path == pathOf(item).toStdString() ||
                    file.rel_path.rfind(prefix, 0) == 0) {
                    paths.insert(file.rel_path);
                }
            }
        }
    }
    QStringList out;
    for (const auto& path : paths) out.push_back(QString::fromStdString(path));
    return out;
}

void MainWindow::decryptSelected() {
    if (!vault_) {
        showError("No vault", "Open a vault first.");
        return;
    }
    QStringList files = selectedFiles();
    if (files.isEmpty()) {
        const auto answer = QMessageBox::question(
            this, "Nothing selected",
            "No file or folder is selected. Decrypt the entire vault instead?",
            QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes);
        if (answer == QMessageBox::Yes) {
            decryptEverything();
        }
        return;
    }
    const QString output = QFileDialog::getExistingDirectory(
        this, "Choose decryption output directory", QFileInfo(current_path_).absolutePath());
    if (output.isEmpty()) return;

    const auto output_path = treecrypt::pathFromUtf8(output.toStdString());
    treecrypt::DecryptOptions options;
    options.verify = true;
    options.use_sidecar = true;
    options.overwrite = overwrite_ && overwrite_->isChecked();
    options.restore_times = true;

    QProgressDialog progress("Decrypting...", "Cancel", 0, std::max<int>(1, files.size()), this);
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);
    progress.setValue(0);
    auto callback = [&](const treecrypt::Progress& p) {
        if (p.files_total) {
            progress.setMaximum(static_cast<int>(std::min<uint64_t>(p.files_total, INT_MAX)));
            progress.setValue(static_cast<int>(std::min<uint64_t>(p.files_done, INT_MAX)));
            progress.setLabelText(
                QString("Decrypting %1\n%2 / %3 files")
                    .arg(QString::fromStdString(p.current))
                    .arg(p.files_done)
                    .arg(p.files_total));
        }
        QApplication::processEvents();
        return !progress.wasCanceled();
    };
    setBusy(true);
    std::vector<std::string> selected;
    for (const auto& path : files) selected.push_back(path.toStdString());
    std::string error;
    auto result = treecrypt::decryptPaths(
        *vault_, selected, output_path, options, callback, &error);
    progress.close();
    setBusy(false);
    if (!result.ok) {
        QString details = QString::fromStdString(result.error.empty() ? error : result.error);
        for (const auto& failure : result.failures) {
            details += "\n• " + QString::fromStdString(failure);
        }
        showError("Decryption failed", details);
        return;
    }
    QString message = QString("Decrypted %1 files (%2).")
                          .arg(result.files)
                          .arg(formatSize(result.bytes));
    if (!result.warnings.empty()) {
        message += "\n";
        for (const auto& warning : result.warnings) {
            message += "\nWarning: " + QString::fromStdString(warning);
        }
    }
    QMessageBox::information(this, "Decryption complete", message);
    statusBar()->showMessage("Decryption complete.", 8000);
}

void MainWindow::decryptEverything() {
    if (!vault_) {
        showError("No vault", "Open a vault first.");
        return;
    }
    const QString output = QFileDialog::getExistingDirectory(
        this, "Choose decryption output directory", QFileInfo(current_path_).absolutePath());
    if (output.isEmpty()) return;
    const auto output_path = treecrypt::pathFromUtf8(output.toStdString());
    treecrypt::DecryptOptions options;
    options.verify = true;
    options.use_sidecar = true;
    options.overwrite = overwrite_ && overwrite_->isChecked();
    options.restore_times = true;
    const uint64_t total = vault_->fileCount();
    QProgressDialog progress("Decrypting the entire vault...", "Cancel", 0, std::max<int>(1, static_cast<int>(std::min<uint64_t>(total, INT_MAX))), this);
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);
    auto callback = [&](const treecrypt::Progress& p) {
        if (p.files_total) {
            progress.setMaximum(static_cast<int>(std::min<uint64_t>(p.files_total, INT_MAX)));
            progress.setValue(static_cast<int>(std::min<uint64_t>(p.files_done, INT_MAX)));
            progress.setLabelText(
                QString("Decrypting %1\n%2 / %3 files")
                    .arg(QString::fromStdString(p.current))
                    .arg(p.files_done)
                    .arg(p.files_total));
        }
        QApplication::processEvents();
        return !progress.wasCanceled();
    };
    setBusy(true);
    std::string error;
    auto result = treecrypt::decryptAll(*vault_, output_path, options, callback, &error);
    progress.close();
    setBusy(false);
    if (!result.ok) {
        QString details = QString::fromStdString(result.error.empty() ? error : result.error);
        for (const auto& failure : result.failures) details += "\n• " + QString::fromStdString(failure);
        showError("Decryption failed", details);
        return;
    }
    QMessageBox::information(
        this, "Decryption complete",
        QString("Decrypted %1 files (%2) to:\n%3")
            .arg(result.files)
            .arg(formatSize(result.bytes))
            .arg(output));
    statusBar()->showMessage("Decryption complete.", 8000);
}

void MainWindow::verifyEverything() {
    if (!vault_) {
        showError("No vault", "Open a vault first.");
        return;
    }
    const auto archives = vault_->archiveCount();
    QProgressDialog progress("Verifying archives...", "Cancel", 0, std::max<int>(1, static_cast<int>(std::min<uint64_t>(archives * 2, INT_MAX))), this);
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);
    auto callback = [&](const treecrypt::Progress& p) {
        if (p.files_total) {
            progress.setMaximum(static_cast<int>(std::min<uint64_t>(p.files_total, INT_MAX)));
            progress.setValue(static_cast<int>(std::min<uint64_t>(p.files_done, INT_MAX)));
            progress.setLabelText(QString("Verifying %1").arg(QString::fromStdString(p.current)));
        }
        QApplication::processEvents();
        return !progress.wasCanceled();
    };
    setBusy(true);
    std::string error;
    auto result = treecrypt::verifyAll(*vault_, callback, &error);
    progress.close();
    setBusy(false);
    if (!result.ok) {
        QString details = QString("Checked %1 archives; %2 failure(s).").arg(result.checked).arg(result.failed);
        for (const auto& item : result.errors) details += "\n• " + QString::fromStdString(item);
        if (!error.empty()) details += "\n" + QString::fromStdString(error);
        showError("Verification failed", details);
        return;
    }
    QMessageBox::information(
        this, "Verification complete",
        QString("All %1 encrypted archive objects verified successfully.").arg(result.checked));
    updateInfo();
}

void MainWindow::updateInfo() {
    if (!vault_) return;
    db_label_->setText("Vault database: " + QString::fromStdString(treecrypt::pathToUtf8(vault_->dbPath())));
    stats_label_->setText(
        QString("Files: %1    Archives: %2    Encrypted size: %3    Key mode: %4")
            .arg(vault_->fileCount())
            .arg(vault_->archiveCount())
            .arg(formatSize(vault_->encryptedBytes()))
            .arg(QString::fromLatin1(treecrypt::keyModeName(vault_->keyMode()))));
    status_label_->setText(
        "Search and browse use decrypted names held only in this process. "
        "Archives remain password-protected; decrypt writes verified originals.");
}

void MainWindow::setBusy(bool busy) {
    if (open_button_) open_button_->setEnabled(!busy);
    if (decrypt_button_) decrypt_button_->setEnabled(!busy);
    if (decrypt_all_button_) decrypt_all_button_->setEnabled(!busy);
    if (verify_button_) verify_button_->setEnabled(!busy);
    setCursor(busy ? Qt::BusyCursor : Qt::ArrowCursor);
}

void MainWindow::showError(const QString& title, const QString& message) {
    QMessageBox::critical(this, title, message);
}

void MainWindow::showAbout() {
    QMessageBox::about(
        this, "About TreeCrypt",
        QString("<h3>TreeCrypt %1</h3>"
                "<p>Encrypted, chunked folder-tree vaults with a local lookup database.</p>"
                "<p>Each archive has a random password stored wrapped by the vault master key; "
                "folders, archive names, and database names are obfuscated or encrypted. "
                "7-Zip provides AES-256 encryption with encrypted headers.</p>"
                "<p>Linux GUI: browse and selectively decrypt. Windows builds are headless "
                "encryption/library builds.</p>")
            .arg(treecrypt::versionString()));
}
