cd /var/www/html
git status
git pull
sudo systemctl reload nginx
sudo tail -n 50 /var/log/nginx/error.log
df -h
free -m
sudo apt update
sudo apt upgrade
mysql -u shopfront -p'{{honeytoken:db_shopfront}}' shopfront
cd /var/www/html
ls -la
sudo chown -R www-data:www-data /var/www/html
exit
