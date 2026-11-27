#pragma once

#include <memory>

#include <QMainWindow>
#include <QString>
#include <QStringList>

#include "treecrypt/treecrypt.h"

class QLineEdit;
class QTreeWidget;
class QTreeWidgetItem;
class QLabel;
class QPushButton;
class QCheckBox;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    bool openVaultPath(const QString& path);
    void setAutoUnlockKeyFile(const QString& path) { auto_key_file_ = path; }
    void setAutoUnlockPassphraseFile(const QString& path) { auto_passphrase_file_ = path; }

private slots:
    void chooseVault();
    void refreshTree();
    void filterTree(const QString& text);
    void decryptSelected();
    void decryptEverything();
    void verifyEverything();
    void showAbout();

private:
    void buildUi();
    void closeVault();
    void populateItem(QTreeWidgetItem* parent, const treecrypt::DirNode& node);
    bool filterItem(QTreeWidgetItem* item, const QString& needle);
    QStringList selectedFiles() const;
    void updateInfo();
    bool runUnlockDialog();
    void setBusy(bool busy);
    void showError(const QString& title, const QString& message);

    std::unique_ptr<treecrypt::Vault> vault_;
    QString auto_key_file_;
    QString auto_passphrase_file_;
    QLineEdit* search_ = nullptr;
    QTreeWidget* tree_ = nullptr;
    QLabel* db_label_ = nullptr;
    QLabel* stats_label_ = nullptr;
    QLabel* status_label_ = nullptr;
    QPushButton* open_button_ = nullptr;
    QPushButton* decrypt_button_ = nullptr;
    QPushButton* decrypt_all_button_ = nullptr;
    QPushButton* verify_button_ = nullptr;
    QCheckBox* overwrite_ = nullptr;
    QString current_path_;
};
