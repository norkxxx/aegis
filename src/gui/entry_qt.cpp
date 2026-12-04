#include "entry.hpp"
#include <QFileDialog>
#include <QInputDialog>
#include <QMessageBox>
#include <QPushButton>
#include <QProgressDialog>
#include <QApplication>
#include <QThread>
namespace entry {
bool delivery_wait(unsigned seconds) {
    QProgressDialog wait(QStringLiteral("Ожидание сертификата от администратора…"),QStringLiteral("Продолжить позже"),0,0);
    wait.setMinimumDuration(0); wait.show();
    for (unsigned i=0;i<seconds*10;++i) {
        QApplication::processEvents();
        if (wait.wasCanceled()) return false;
        QThread::msleep(100);
    }
    return true;
}
std::optional<std::string> input(const wchar_t* prompt, bool secret) {
    bool ok{};
    auto answer = QInputDialog::getText(nullptr,QStringLiteral("Aegis"),QString::fromWCharArray(prompt),
            secret ? QLineEdit::Password : QLineEdit::Normal,{},&ok);
    if (!ok) return {};
    return answer.toStdString();
}
std::filesystem::path file(const wchar_t* prompt, bool save, const wchar_t* name) {
    return (save ? QFileDialog::getSaveFileName(nullptr,QString::fromWCharArray(prompt),QString::fromWCharArray(name))
                 : QFileDialog::getOpenFileName(nullptr,QString::fromWCharArray(prompt))).toStdString();
}
void message(const wchar_t* text) { QMessageBox::information(nullptr,QStringLiteral("Aegis"),QString::fromWCharArray(text)); }
int choose(const wchar_t* title, const wchar_t* a, const wchar_t* b, const wchar_t* c) {
    QMessageBox box;
    box.setWindowTitle(QStringLiteral("Aegis"));
    box.setText(QString::fromWCharArray(title));
    auto first = box.addButton(QString::fromWCharArray(a),QMessageBox::ActionRole);
    auto second = box.addButton(QString::fromWCharArray(b),QMessageBox::ActionRole);
    auto third = c ? box.addButton(QString::fromWCharArray(c),QMessageBox::ActionRole) : nullptr;
    box.addButton(QMessageBox::Cancel);
    box.exec();
    return box.clickedButton()==first ? 0 : box.clickedButton()==second ? 1 :
        (third && box.clickedButton()==third ? 2 : -1);
}
}

#include <QProcess>
#include <QStandardPaths>
namespace entry {
void enable_background(const std::filesystem::path& vault){
    auto exe=QCoreApplication::applicationFilePath();
    auto launcher=std::filesystem::path(exe.toStdString()).parent_path().parent_path()/"aegis";
    if(std::filesystem::is_regular_file(launcher))exe=QString::fromStdString(launcher.string());
    auto quote=[](std::string value){
        std::string result="\"";
        for(auto c:value){
            if(c=='\n'||c=='\r')throw aegis::Error("invalid startup path");
            if(c=='%' )result+='%';
            if(c=='"' || c=='$' || c=='`' || c=='\\')result+="\\\\";
            result+=c;
        }
        return result+"\"";
    };
    auto path=std::filesystem::path(QStandardPaths::writableLocation(QStandardPaths::ConfigLocation).toStdString())/"autostart"/"aegis.desktop";
    auto line="[Desktop Entry]\nType=Application\nName=Aegis\nExec="+quote(exe.toStdString())+" --background "+quote(vault.string())+"\nTerminal=false\n";
    if(!std::filesystem::exists(path)||aegis::read_text_file(path)!=line)aegis::atomic_write_text(path,line);
    if(!QProcess::startDetached(exe,{QStringLiteral("--background"),QString::fromStdString(vault.string())}))throw aegis::Error("background launch");
}
}
