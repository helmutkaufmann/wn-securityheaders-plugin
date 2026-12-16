<?php namespace Mercator\SecurityHeaders\Updates;

use Schema;
use Winter\Storm\Database\Updates\Migration;

class CreateViolations extends Migration
{
    public function up()
    {
        Schema::create('mercator_securityheaders_violations', function ($table) {
            $table->increments('id');
            $table->string('hash', 64)->unique();
            $table->string('page');
            $table->string('directive', 40);
            $table->string('blocked');
            $table->unsignedInteger('hits')->default(1);
            $table->timestamps();
        });
    }

    public function down()
    {
        Schema::dropIfExists('mercator_securityheaders_violations');
    }
}
