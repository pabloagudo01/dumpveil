CREATE TABLE `users` (`id` int(11) NOT NULL AUTO_INCREMENT, `email` varchar(100) NOT NULL, `first_name` varchar(45) NOT NULL, `salary` decimal(10,2) DEFAULT NULL, PRIMARY KEY (`id`), UNIQUE KEY `email` (`email`)) ENGINE=InnoDB;
INSERT INTO `users` VALUES (1,'alice@example.com','Alice',1000.00),(2,'bob@example.org','Bob',2000.00);
CREATE TABLE `orders` (`order_id` int(11) NOT NULL AUTO_INCREMENT, `user_id` int(11) NOT NULL, `note` text, PRIMARY KEY (`order_id`), KEY (`user_id`), CONSTRAINT `fk_u` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`)) ENGINE=InnoDB;
INSERT INTO `orders` VALUES (10,1,'contact alice@example.com or +1 415 555 1234 card 4111 1111 1111 1111'),(11,2,'nothing here');
