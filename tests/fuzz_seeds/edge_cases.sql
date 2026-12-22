-- DumpVeil fuzz seed: composite keys, enums, inline PII, comments
/*!40101 SET NAMES utf8 */;
DROP TABLE IF EXISTS `departments`;
CREATE TABLE `departments` (
  `dept_no` char(4) NOT NULL,
  `dept_name` varchar(40) NOT NULL,
  PRIMARY KEY (`dept_no`),
  UNIQUE KEY `dept_name` (`dept_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
INSERT INTO `departments` VALUES ('d001','Engineering'),('d002','Sales & Marketing');
DROP TABLE IF EXISTS `staff`;
CREATE TABLE `staff` (
  `staff_id` int(11) NOT NULL AUTO_INCREMENT,
  `dept_no` char(4) NOT NULL,
  `email` varchar(80) NOT NULL,
  `full_name` varchar(80) NOT NULL,
  `gender` enum('M','F','X') DEFAULT NULL,
  `salary` decimal(10,2) DEFAULT NULL,
  `born_on` date NOT NULL,
  `note` text,
  PRIMARY KEY (`staff_id`),
  UNIQUE KEY `email` (`email`),
  KEY `dept_idx` (`dept_no`),
  CONSTRAINT `staff_dept_fk` FOREIGN KEY (`dept_no`) REFERENCES `departments` (`dept_no`)
) ENGINE=InnoDB AUTO_INCREMENT=101 DEFAULT CHARSET=utf8;
-- alice@example.com leaked in a comment
INSERT INTO `staff` VALUES (1,'d001','alice@example.com','Alice Smith','F',50000.00,'1990-04-12','Call +1 415 555 1234, card 4111 1111 1111 1111, SSN 123-45-6789'),(2,'d002','bob@example.org','Bob Jones','M',60000.00,'1984-11-02',NULL);
